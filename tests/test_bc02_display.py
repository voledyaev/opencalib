"""Исходный узел BC02 и байтовая проекция PID 04 различаются после переполнения."""
import re
from pathlib import Path

import pytest
from _images import DIR

from opencalib import cli, core, maps


@pytest.mark.parametrize(("code", "expected"), [
    (0, "0.00"), (180, "6.27"), (450, "15.69"), (1000, "34.90"),
    (1950, "68.24"), (2400, "84.31"), (2700, "94.90"),
    (2855, "100.00"), (2856, "0.00"), (21845, "65.10"), (21846, "0.00"),
    (65535, "65.10"),
])
def test_pid04_word_and_byte_overflow(code, expected):
    assert f"{maps.pid04_percent(code):.2f}" == expected


@pytest.fixture
def fw():
    path = Path(DIR) / "stock_public" / "I414DA01.bin"
    if not path.is_file():
        pytest.skip("нет образа I414DA01")
    return core.Firmware.load(path)


def test_cli_shows_projection_with_raw_axis_only_when_marked(fw, capsys):
    m = fw.find_map("0x85D4C")
    assert m.pid04_x
    for mode in ("cur", "stock", "diff"):
        cli._print_map(m, fw.data, mode)
        output = capsys.readouterr().out
        assert "[код BC02]" in output and "PID 04, %" in output
        assert re.search(r"^\s*180\s+6\.27 \|", output, re.MULTILINE)
        assert re.search(r"^\s*2700\s+94\.90 \|", output, re.MULTILINE)
    cli._print_map(fw.find_map("0x86265"), fw.data, "cur")
    assert re.search(r"^PID 04, % +6\.27 ", capsys.readouterr().out, re.MULTILINE)
    cli._print_map(fw.find_map("0x8B4CA"), fw.data, "cur")
    assert "PID 04" not in capsys.readouterr().out


def test_curve_layout_preserves_raw_word_at_pid04_wrap(capsys):
    m = maps.Map({"kind": "1D", "shape": [3], "data": 6, "desc": 0, "dtype": "u8",
                  "stock": [1, 2, 3], "x": {"n": 3, "addr": 0, "dtype": "u16",
                  "unit": "код BC02", "stock": [0, 2855, 2856]}})
    cli._print_map(m, bytes.fromhex("0000 270b 280b 010203"), "cur")
    output = capsys.readouterr().out
    assert re.search(r"^\s*X\s*: +0 +2855 +2856$", output, re.MULTILINE)
    assert re.search(r"^PID 04, %: +0\.00 +100\.00 +0\.00$", output, re.MULTILINE)


def test_tk_displays_bc02_next_to_raw_and_keeps_graph_abscissa(fw):
    tk = pytest.importorskip("tkinter")
    from tkinter import ttk

    from opencalib import gui
    from opencalib.curve import CurveWindow

    try:
        root = tk.Tk()
    except tk.TclError as error:
        pytest.skip(str(error))
    try:
        app = gui.App(root)
        app.fw = fw
        catalog = fw.map_catalog()
        m = catalog.find("0x85D4C")
        assert m.pid04_x
        box = ttk.Frame(tk.Toplevel(root))
        box.pack(fill="both", expand=True)
        app._show_map(m, box, catalog, lambda _: None)
        root.update()
        ed = app._ed
        for i, raw, display in ((0, "180", "6.27"), (15, "2700", "94.90")):
            entry = ed["entries"]["x"][i][0]
            label = ed["pid_labels"][i]
            assert entry.winfo_ismapped() and label.winfo_ismapped()
            assert entry.get() == raw and label.cget("text") == display
            assert int(label.grid_info()["column"]) == int(entry.grid_info()["column"]) + 1
        graph = CurveWindow(root, ed)
        graph.direction.current(1)
        graph.direction.event_generate("<<ComboboxSelected>>")
        root.update()
        assert graph.axis == "X" and graph.offset == 0
        assert graph.lines[0].x == m.x.stock
    finally:
        root.destroy()


def test_pid10_preserves_codes_and_wraps_before_division(fw, capsys):
    assert [maps.pid10_gps(code) for code in (36, 2621, 2622, 3000, 3600)] == [1, 72.80, 0.01, 10.51, 27.18]
    m = fw.find_map("0x87DCD")
    assert m.pid10_x and "2622" in m.note and "переполняется" in m.note
    cli._print_map(m, fw.data, "cur")
    output = capsys.readouterr().out
    assert "2400   3600" in output and "PID 10, г/с:" in output and "66.66  27.18" in output
    cli._print_map(fw.find_map("0x86F48"), fw.data, "stock")
    lines = capsys.readouterr().out.splitlines()
    projection = next(s for s in lines if s.startswith("PID 10, г/с"))
    assert "30.55" in projection
    assert projection.index("2.77") + len("2.77") == next(s for s in lines if "|" in s).index("23") + len("23 ")
    cli._print_map(fw.find_map("0x8BA58"), fw.data, "cur")
    assert "PID 10" not in capsys.readouterr().out
