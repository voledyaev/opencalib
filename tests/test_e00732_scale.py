"""The nominal E00732 scale applies to the input word of both curves and matrices."""
from pathlib import Path

import pytest
from _images import DIR

from opencalib import cli, core, maps


@pytest.fixture
def fw():
    path = Path(DIR) / "stock_public" / "I414DA01.bin"
    if not path.is_file():
        pytest.skip("нет образа I414DA01")
    return core.Firmware.load(path)


def test_factory_axis_shows_internal_scale_beside_raw_and_rpm(fw, capsys):
    cat = fw.map_catalog()
    m = cat.find("0x8B4CA")
    assert {n.id for n in cat.maps if n.x.internal_scale_x} == {m.id, "0x8900A"}
    assert m.coordinate("x", 10000) == "10000 код E00732 (20 % шкалы)"
    assert m.x.projection_display(49999) == "99.998"
    assert m.x.projection_display(50001) == "100.002"
    assert not m.x.pid_label
    for mode in ("cur", "stock", "diff"):
        cli._print_map(m, fw.data, mode)
        text = capsys.readouterr().out
        raw, projected = [line.split(":", 1)[1].split() for line in text.splitlines()
                          if line.lstrip().startswith(("X ", "% шкалы:"))]
        assert raw == ["0", "10000", "20000", "30000", "40000", "50000"]
        assert projected == ["0", "20", "40", "60", "80", "100"]
        assert "PID" not in text
        if mode != "diff":
            assert "1216" in text and "3700" in text


@pytest.mark.parametrize(("part", "unit"), [("x", "код E00C18"), ("x", "код E00DC9"), ("y", "код E00732")])
def test_scale_does_not_transfer_to_another_signal_or_axis(part, unit):
    axis = maps.Axis(part, {"addr": 0, "dtype": "u16", "unit": unit, "n": 1, "stock": [10000]}, False)
    assert not axis.projection_label


def test_tk_table_cell_hint_and_graph_agree_on_50000_scale(fw):
    tk = pytest.importorskip("tkinter")
    from tkinter import ttk

    from opencalib.curve import CurveWindow
    from opencalib.gui import App
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(str(exc))
    try:
        app = App(root)
        app.fw = fw
        cat = fw.map_catalog()
        m = cat.find("0x8B4CA")
        box = ttk.Frame(tk.Toplevel(root))
        box.pack(fill="both", expand=True)
        app._show_map(m, box, cat, lambda _: None)
        root.update()
        ed = app._ed
        entry = ed["entries"]["x"][3][0]
        assert entry.get() == "30000"
        grid = entry.master
        assert grid.grid_slaves(row=0, column=1)[0].cget("text") == "% шкалы"
        assert grid.grid_slaves(row=4, column=1)[0].cget("text") == "60"
        app._select_cell("data", 3)
        assert "X = 30000 код E00732 (60 % шкалы)" in ed["comparison"].cget("text")
        g = CurveWindow(root, ed)
        g.geometry("570x390")
        root.update()
        g.select(3)
        assert g.x_label == "X, код E00732" and g.lines[0].x == m.x.stock
        assert "X = 30000 код E00732 (60 % шкалы)" in g.legend_labels[0].cget("text")
        assert "Значение 3700 об/мин" in g.legend_labels[0].cget("text")
    finally:
        root.destroy()
