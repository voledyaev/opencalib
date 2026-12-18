"""На графике код определяет координату точки, а PID объясняет её для каждого снимка."""
from pathlib import Path

import pytest
from _images import DIR

from opencalib import core
from opencalib.compare import MapComparison

tk = pytest.importorskip("tkinter")
from opencalib.curve import CurveWindow


@pytest.fixture
def view():
    path = Path(DIR) / "stock_public" / "I414DA01.bin"
    if not path.is_file():
        pytest.skip("нет образа I414DA01")
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(str(exc))
    errors = []
    root.report_callback_exception = lambda *args: errors.append(args)
    try:
        yield root, core.Firmware.load(path)
        root.update()
        assert not errors
    finally:
        root.destroy()


def snapshot(m):
    return {"x": list(m.x.stock), "y": list(m.y.stock) if m.y else [], "data": list(m.stock)}


@pytest.mark.parametrize(("key", "part", "left", "right", "label", "low", "high"), [
    ("0x85D4C", "x", 2855, 2856, "PID 04, %", "100.00", "0.00"),
    ("0x86F48", "y", 2621, 2622, "PID 10, г/с", "72.80", "0.01"),
])
def test_pid_wrap_changes_legend_for_each_file_and_slice_not_plot_axis(view, key, part, left, right, label, low, high):
    root, fw = view
    m = fw.find_map(key)
    before, after = snapshot(m), snapshot(m)
    before[part][-1], after[part][-1] = left, right
    g = CurveWindow(root, comparison=MapComparison(m, before, after, []))
    g.geometry("570x390")
    node = m.x.n - 1 if part == "x" else m.y.n - 1
    row, col = (node, 2) if part == "x" else (2, node)
    g.follow("data", row * m.cols + col)
    root.update()
    for direction in ("Y", "X"):
        g.direction.current(0 if direction == "Y" else 1)
        g.direction.event_generate("<<ComboboxSelected>>")
        root.update()
        for index, (file, raw, diagnostic) in enumerate((("А", left, low), ("Б", right, high))):
            item = g.legend_labels[index]
            text = item.cget("text")
            assert f"Файл {file}" in text and f"{part.upper()} = {raw} код" in text
            assert f"({label} {diagnostic})" in text
            assert "X = " in text and "Y = " in text and "Значение " in text
            assert item.winfo_ismapped() and item.winfo_reqheight() <= item.winfo_height()
            assert item.winfo_rootx() + item.winfo_reqwidth() <= g.winfo_rootx() + g.winfo_width()
        assert g.bottom > 34 and not g.by_index
        if g.axis.lower() == part:
            assert g.lines[0].x[-1] == left and g.lines[1].x[-1] == right
            assert g.points[1][-1][0] > g.points[0][-1][0]
        else:
            assert g.lines[0].fixed_x == left and g.lines[1].fixed_x == right
    narrow = g.legend_labels[0].winfo_reqheight()
    g.geometry("940x480")
    root.update()
    assert g.legend_labels[0].winfo_reqheight() <= narrow
    first, second = g.legend_labels
    assert first.winfo_rooty() + first.winfo_height() <= second.winfo_rooty()
    assert second.winfo_rooty() + second.winfo_height() <= g.winfo_rooty() + g.winfo_height()


def test_1d_bc36_draft_and_invalid_axis(view):
    root, fw = view
    m = fw.find_map("0x87DDB")
    ed = {"map": m, "shown": snapshot(m), "pending": {"x": {6: 2622}, "y": {}, "data": {}}, "invalid": set()}
    g = CurveWindow(root, ed)
    g.geometry("570x390")
    root.update()
    g.select(6)
    texts = [label.cget("text") for label in g.legend_labels]
    assert len(texts) == 3
    assert "X = 3600 код BC36 (PID 10, г/с 27.18)" in texts[0]
    assert "Черновик" in texts[2] and "X = 2622 код BC36 (PID 10, г/с 0.01)" in texts[2]
    assert all("Y = " not in text for text in texts)
    ed["invalid"].add(("x", 6))
    g.schedule()
    root.update()
    assert len(g.legend_labels) == 2 and "Ошибка ввода" in g.status.cget("text")
    assert all("2622" not in label.cget("text") for label in g.legend_labels)
