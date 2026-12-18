"""Navigate from a report address to a cell or shared axis and its plot."""
from pathlib import Path

import pytest
from _images import STOCK

tk = pytest.importorskip("tkinter")

from opencalib import core
from opencalib.compare import compare
from opencalib.compare_gui import MapChanges


def test_find_changed_axis_and_cell_in_two_file_comparison(tmp_path):
    if not Path(STOCK).is_file():
        pytest.skip("нет заводского I444GI04")
    try:
        root = tk.Tk()
    except tk.TclError as error:
        pytest.skip(str(error))
    errors = []
    root.report_callback_exception = lambda *error: errors.append(error)
    try:
        a = core.Firmware.load(STOCK)
        b = core.Firmware.load(STOCK)
        table = b.find_map("0x86FD6")
        data_i = table.cols + 2
        b.set_map(table, {"data": {data_i: table.stock[data_i] + 1}, "x": {1: table.x.stock[1] + 1}})
        rpm = b.find_map("0x8505E")
        last = rpm.size - 1
        b.set_map(rpm, {"data": {last: rpm.stock[last] + 1}})
        path = tmp_path / "b.bin"
        b.save(path)
        report = compare(a, core.Firmware.load(path))
        path.unlink()
        view = MapChanges(root, report)
        view.show(table.id)
        view.geometry("660x390")
        root.update()
        assert view.graph_button.winfo_rootx() + view.graph_button.winfo_width() <= view.winfo_rootx() + view.winfo_width()
        view.query.set(table.name.swapcase())
        root.update()
        assert view.visible == [table.id]
        assert table.title in view.choice.get()
        view.plot()
        root.update()
        assert view.graph.axis == "Y" and (view.graph.row, view.graph.index) == (1, 2)

        assert view.graph.rows.get() == f"2 · {table.x.stock[1]} → {table.x.stock[1] + 1}"

        view.query.set(f"@0X{table.x.addr + 2 + 1:08X}")
        root.update()
        assert len(view.visible) > 1 and table.id in view.visible
        assert view.pair.changes[int(view.tree.selection()[0])].part == "x"
        assert view.graph.axis == "X" and view.graph.index == 1
        assert [series.x[1] for series in view.graph.lines] == [table.x.stock[1], table.x.stock[1] + 1]
        assert "ещё" in view.detail.cget("text")

        peer = next(key for key in view.visible if key != table.id)
        view.choice.current(view.visible.index(peer))
        view.choice.event_generate("<<ComboboxSelected>>")
        root.update()
        assert view.pair.table.id == peer and not view.graph.winfo_exists()
        assert view.pair.changes[int(view.tree.selection()[0])].address == table.x.addr + 2

        view.query.set(f"{table.data + data_i * table.width:x}")
        root.update()
        assert view.visible == [table.id]
        assert view.pair.changes[int(view.tree.selection()[0])].index == data_i
        view.query.set(f"0x{rpm.data + rpm.size * rpm.width - 1:X}")
        root.update()
        assert view.visible == [rpm.id]
        assert view.pair.changes[int(view.tree.selection()[0])].index == last
        # A bare map address locates a changed map, @ requires a changed field at that byte.
        view.query.set(rpm.id)
        root.update()
        assert rpm.id in view.visible
        view.query.set("@" + rpm.id)
        root.update()
        assert rpm.id not in view.visible
        view.query.set("нет такой карты")
        root.update()
        assert not view.tree.get_children() and view.graph_button.instate(["disabled"])
        assert "Нет совпадений" in view.caption.cget("text")
        view.show(peer, "x")
        root.update()
        assert view.query.get() == "" and view.pair.table.id == peer
        assert not errors
    finally:
        root.destroy()
