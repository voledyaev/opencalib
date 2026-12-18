"""Адрес поля и координаты относятся к выбранному узлу, в том числе в черновике."""
from pathlib import Path

import pytest
from _images import DIR, STOCK

tk = pytest.importorskip("tkinter")
from opencalib import core, gui


@pytest.fixture
def editor():
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(str(exc))
    errors = []
    root.report_callback_exception = lambda *error: errors.append(error)
    try:
        app = gui.App(root)
        root.geometry("1024x640")
        yield app, root
        root.update()
        assert not errors
    finally:
        root.destroy()


def open_map(app, root, path, key):
    if not Path(path).is_file():
        pytest.skip(f"нет {Path(path).name}")
    app.path = str(path)
    app.fw = core.Firmware.load(path)
    app._map_sel = key
    app._refresh(opening=True)
    app.nb.select(app.tab_map)
    root.update()
    return app._ed


def select(root, ed, part, index):
    ed["entries"][part][index][0].focus_force()
    root.update()
    return str(ed["comparison"].cget("text"))


def test_hint_tracks_only_selected_axes_and_draft_without_changing_image(editor):
    app, root = editor
    ed = open_map(app, root, STOCK, "0x86FD6")
    m = ed["map"]
    image = bytes(app.fw.data)
    i = m.cols + 2
    text = select(root, ed, "data", i)
    assert f"0x{m.data + i*m.width:05X} · Строка 2, столбец 3" in text
    assert "X = 348 код" in text and "Y = 840 об/мин" in text
    assert f"В образе {m.stock[i]} · Заводское {m.stock[i]} · Разница +0" in text

    ed["entries"]["x"][1][0].draft_value.set("350")
    ed["entries"]["data"][i][0].draft_value.set("55")
    assert "X = 350 код (черновик)" in ed["comparison"].cget("text")
    assert "Черновик 55" in ed["comparison"].cget("text")
    ed["entries"]["y"][2][0].draft_value.set("?")
    text = ed["comparison"].cget("text")
    assert "Y = ошибка ввода" in text and "840 об/мин" not in text
    ed["entries"]["x"][0][0].draft_value.set("200")
    assert ed["comparison"].cget("text") == text
    text = select(root, ed, "y", 2)
    assert f"0x{m.y.addr + 2*m.y.width:05X} · Ось Y, столбец 3" in text
    assert "X =" not in text and "В образе 840" in text
    assert "Черновик: ошибка ввода" in text
    assert bytes(app.fw.data) == image


def test_hint_word_offsets_temperatures_and_wrapping_in_narrow_pane(editor):
    app, root = editor
    ed = open_map(app, root, STOCK, "0x8505E")
    m = ed["map"]
    text = select(root, ed, "data", 1)
    assert f"0x{m.data + 2:05X} · Строка 2 · X = -25 °C (код 15)" in text
    assert "столбец" not in text and "Y =" not in text
    text = select(root, ed, "x", 1)
    assert f"0x{m.x.addr + m.x.width:05X} · Ось X, строка 2" in text

    ed = open_map(app, root, Path(DIR) / "stock_public" / "I414DA01.bin", "0x89B56")
    m = ed["map"]
    text = select(root, ed, "data", m.cols + 2)
    assert f"0x{m.data + 2 * (m.cols + 2):05X} · Строка 2, столбец 3" in text
    assert "X = 600 код BC02 (PID 04, %" in text and "Y = 1680 об/мин" in text
    hint = ed["comparison"]
    assert 0 < int(str(hint.cget("wraplength"))) < hint.winfo_width()
    assert hint.winfo_reqwidth() <= ed["box"].winfo_width()
    assert hint.winfo_height() >= hint.winfo_reqheight()


def test_hint_for_report_link_uses_selected_maps_shared_word(editor):
    from opencalib.compare import compare

    app, root = editor
    open_map(app, root, STOCK, "0x86FD6")
    b = core.Firmware(app.fw.data)
    m = b.find_map("0x8505E")
    last = m.x.n - 1
    b.set_map(m, {"x": {last: m.x.stock[last] + 1}})
    pair = compare(app.fw, b).maps["0x85152"]
    change, = pair.changes
    app._open_compared_cell(app._saved, pair.table.id, change)
    root.update()
    ed = app._ed
    assert ed["map"].id == pair.table.id
    assert ed["selection"] == ("x", last)
    assert f"0x{change.address:05X} · Ось X, строка {last + 1}" in ed["comparison"].cget("text")
    assert f"В образе {change.before}" in ed["comparison"].cget("text")


@pytest.mark.parametrize(("key", "part", "index", "expected"), [
    ("0x86F48", "y", 5, "Y = 1100 код BC36 (PID 10, г/с 30.55)"),
    ("0x87DDB", "x", 6, "X = 3600 код BC36 (PID 10, г/с 27.18)"),
])
def test_hint_keeps_internal_air_coordinate_beside_pid10(editor, key, part, index, expected):
    app, root = editor
    ed = open_map(app, root, Path(DIR) / "stock_public" / "I414DA01.bin", key)
    assert expected in select(root, ed, part, index)
