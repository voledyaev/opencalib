"""Черновик ячеек карты проходит реальные Tk-события и файловые операции."""
from pathlib import Path
from unittest.mock import Mock

import pytest

tk = pytest.importorskip("tkinter")
from tkinter import ttk

from _images import DIR, STOCK

from opencalib import core, gui, m74


def widget(parent, cls, name=None):
    for child in parent.winfo_children():
        if isinstance(child, cls) and (name is None or child.winfo_name() == name):
            return child
        found = widget(child, cls, name)
        if found is not None:
            return found


@pytest.fixture
def editor(monkeypatch):
    if not Path(STOCK).is_file():
        pytest.skip("нет образа I444GI04")
    try:
        root = tk.Tk()
    except tk.TclError as error:
        pytest.skip(f"Tk недоступен: {error}")
    callbacks = []
    root.report_callback_exception = lambda *error: callbacks.append(error)
    try:
        app = gui.App(root)
        app.path = STOCK
        app.fw = core.Firmware.load(STOCK)
        m = next(m for m in app.fw.map_catalog().maps if not app.fw.map_problems(m))
        app._map_sel = m.id
        app._refresh()
        app.nb.select(app.tab_map)
        app.safety.set(False)
        root.update()
        for name in ("askyesno", "showerror", "showinfo"):
            monkeypatch.setattr(gui.messagebox, name, Mock(return_value=True))
        yield app, m, root
        root.update()
        assert not callbacks
    finally:
        root.destroy()


def edit(app, part, i, text):
    entry = app._ed["entries"][part][i][0]
    entry.delete(0, "end")
    entry.insert(0, str(text))
    return entry


def test_save_includes_focused_data_and_axis_even_from_another_tab(editor, tmp_path, monkeypatch):
    app, m, root = editor
    value = m.stock[0] ^ 1
    axis = m.x.read(app.fw.data)[0] + 1
    edit(app, "data", 0, value)
    edit(app, "x", 0, axis)
    app.nb.select(app.tab_par)
    root.update()
    target = tmp_path / "saved.bin"
    monkeypatch.setattr(gui.filedialog, "asksaveasfilename", lambda **kw: str(target))
    app.save_as()
    loaded = core.Firmware.load(target)
    assert gui.messagebox.showinfo.called
    assert not app._has_draft() and not app.dirty
    assert target.name in app.lbl_info.cget("text") and "несохранённые" not in app.lbl_info.cget("text")
    assert m.read(loaded.data)[0] == value and m.x.read(loaded.data)[0] == axis


def test_save_refusal_and_invalid_text_preserve_file_and_draft(editor, tmp_path, monkeypatch):
    app, m, _ = editor
    value = m.stock[0] ^ 1
    entry = edit(app, "data", 0, value)
    target = tmp_path / "output.bin"
    target.write_bytes(b"sentinel")
    monkeypatch.setattr(gui.filedialog, "asksaveasfilename", lambda **kw: str(target))
    gui.messagebox.askyesno.return_value = False
    app.save_as()
    assert entry.get() == str(value) and app._has_draft()
    gui.messagebox.askyesno.return_value = True
    edit(app, "data", 0, "error")
    app.save_as()
    assert gui.messagebox.showerror.called and not gui.messagebox.showinfo.called
    assert not app._map_commit()
    assert app._has_draft() and target.read_bytes() == b"sentinel"
    assert m.read(app.fw.data)[0] == m.stock[0]


def test_selection_filter_and_tab_keep_or_explicitly_discard_draft(editor):
    app, m, root = editor
    value = m.stock[0] ^ 1
    edit(app, "data", 0, value)
    tree = widget(app.tab_map, ttk.Treeview)
    combo = widget(app.tab_map, ttk.Combobox)
    gui.messagebox.askyesno.return_value = False
    other = next(key for key in tree.get_children() if key != m.id)
    tree.selection_set(other)
    root.update()
    assert tree.selection() == (m.id,)
    combo.set("2D" if m.kind == "1D" else "1D")
    combo.event_generate("<<ComboboxSelected>>")
    root.update()
    assert combo.get() == "все" and tree.selection() == (m.id,)
    app.nb.select(app.tab_par)
    app.nb.select(app.tab_map)
    root.update()
    assert app._ed["pending"]["data"][0] == value
    gui.messagebox.askyesno.return_value = True
    combo.set("отличаются от стока")
    combo.event_generate("<<ComboboxSelected>>")
    root.update()
    assert not tree.exists(m.id) and app._ed is None and app._map_sel is None


def test_open_cancel_failure_and_applied_unsaved_map(editor, tmp_path, monkeypatch):
    app, m, _ = editor
    edit(app, "data", 0, m.stock[0] ^ 1)
    original = app.fw
    monkeypatch.setattr(gui.filedialog, "askopenfilename", lambda **kw: str(tmp_path / "absent.bin"))
    app.open_file()
    assert app.fw is original and app._has_draft()
    monkeypatch.setattr(gui.filedialog, "askopenfilename", lambda **kw: STOCK)
    gui.messagebox.askyesno.return_value = False
    app.open_file()
    assert app.fw is original and app._has_draft()
    assert app._map_commit() and app.dirty
    app.open_file()
    assert app.fw is original and app.dirty
    gui.messagebox.askyesno.return_value = True
    app.open_file()
    assert app.fw is not original and not app.dirty and not app._has_draft()


def test_save_retries_after_io_error_and_checks_axis_before_writing(editor, tmp_path, monkeypatch):
    app, m, _ = editor
    target = tmp_path / "output.bin"
    target.write_bytes(b"sentinel")
    monkeypatch.setattr(gui.filedialog, "asksaveasfilename", lambda **kw: str(target))
    axis = m.x.read(app.fw.data)
    edit(app, "x", 0, axis[1])
    app.save_as()
    assert app._has_draft() and target.read_bytes() == b"sentinel"
    assert not gui.messagebox.showinfo.called and m.x.read(app.fw.data) == axis
    edit(app, "x", 0, axis[0])
    value = m.stock[0] ^ 1
    edit(app, "data", 0, value)
    with monkeypatch.context() as temp:
        temp.setattr(app.fw, "save", Mock(side_effect=OSError("disk full")))
        app.save_as()
    assert app.dirty and m.read(app.fw.data)[0] == value
    assert not gui.messagebox.showinfo.called and target.read_bytes() == b"sentinel"
    app.save_as()
    assert gui.messagebox.showinfo.called and not app.dirty
    assert m.read(core.Firmware.load(target).data)[0] == value


def test_window_close_can_keep_pending_and_applied_edits(editor, monkeypatch):
    app, m, root = editor
    close = root.protocol("WM_DELETE_WINDOW")
    with monkeypatch.context() as temp:
        destroy = Mock()
        temp.setattr(root, "destroy", destroy)
        root.tk.call(close)
        assert destroy.call_count == 1 and not gui.messagebox.askyesno.called
        edit(app, "data", 0, m.stock[0] ^ 1)
        gui.messagebox.askyesno.return_value = False
        root.tk.call(close)
        assert destroy.call_count == 1 and app._has_draft()
        assert app._map_commit()
        root.tk.call(close)
        assert destroy.call_count == 1 and app.dirty
        gui.messagebox.askyesno.return_value = True
        root.tk.call(close)
        assert destroy.call_count == 2


def test_adjacent_tab_action_keeps_draft_when_refresh_is_declined(editor):
    app, m, root = editor
    edit(app, "data", 0, m.stock[0] ^ 1)
    tree = widget(app.tab_raw, ttk.Treeview)
    key = next(k for k in tree.get_children() if tree.set(k, "addr") == "0x8099C")
    app.nb.select(app.tab_raw)
    tree.selection_set(key)
    root.update()
    old = int(tree.set(key, "val"), 16)
    assert widget(app.tab_raw, ttk.Entry, "expect").get() == f"{old:02X}"
    widget(app.tab_raw, ttk.Entry, "value").insert(0, f"{old ^ 1:02X}")
    widget(app.tab_raw, ttk.Button, "raw_preview").invoke()
    root.update()
    win = root.nametowidget(".raw_report")
    apply = widget(win, ttk.Button, "apply_raw")
    assert apply.instate(["!disabled"])
    gui.messagebox.askyesno.return_value = False
    apply.invoke()
    assert app.fw.data[0x8099C] == old and app._has_draft() and not app.dirty and not app.fw.log
    gui.messagebox.askyesno.return_value = True
    apply.invoke()
    assert app.fw.data[0x8099C] == old ^ 1 and not app._has_draft() and app.dirty


def test_exact_thresholds_and_failed_second_field_keep_first_unchanged(editor):
    app, _, root = editor
    # A scale limited to the suggested range used to display 85 for a stored 82.
    app.fw.set_param("Ind_Vent", [82, 102])
    app._refresh(opening=True)
    assert app.nb.select() == str(app.tab_summary)
    widget(app.tab_summary, ttk.Button, "manual_params").invoke()
    assert app.nb.select() == str(app.tab_par)
    prm, before = app.fw.read_param("Ind_Vent")
    seen = []

    def enter_pair():
        dialog = widget(app, gui.ParameterDialog)
        try:
            first, second = dialog.fields
            seen.append([first.get(), second.get()])
            first.delete(0, "end")
            first.insert(0, "96")
            second.delete(0, "end")
            second.insert(0, "900")
            dialog.ok()
            seen.append(app.fw.read_param(prm.key)[1])
            second.delete(0, "end")
            second.insert(0, "100")
            dialog.ok()
        finally:
            if dialog.winfo_exists():
                dialog.cancel()

    root.after(100, enter_pair)
    app._do_param(prm)
    assert seen == [["82", "102"], before]
    assert gui.messagebox.showerror.called and not gui.messagebox.askyesno.called
    assert app.dirty and app.fw.read_param(prm.key)[1] == [96, 100]


def test_new_image_relocks_experimental_parameters_and_labels_field_limits(editor, monkeypatch):
    image = Path(DIR) / "stock_public_797" / "B120EQ16.bin"
    if not image.exists():
        pytest.skip("нет образа B120EQ16")
    app, _, _ = editor
    monkeypatch.setattr(gui.filedialog, "askopenfilename", lambda **kw: str(image))
    app.open_file()
    assert app.safety.get()
    for box, prm in zip(app.tab_par.winfo_children(), app.fw.params()):
        labels = [child.cget("text") for child in box.winfo_children() if isinstance(child, ttk.Label)]
        assert prm.note in labels
        assert any(f"Пределы поля: 0–{prm.limits[1]}" in label for label in labels)
        assert not any("Ориентир" in label for label in labels)


def test_unidentified_image_disables_save_before_file_picker(editor, tmp_path, monkeypatch):
    app, _, _ = editor
    image = tmp_path / "unknown.bin"
    image.write_bytes(bytes(512))
    monkeypatch.setattr(gui.filedialog, "askopenfilename", lambda **kw: str(image))
    picker = Mock()
    monkeypatch.setattr(gui.filedialog, "asksaveasfilename", picker)
    app.open_file()
    assert "Сохранение недоступно" in app.lbl_info.cget("text")
    assert app.btn_save.instate(["disabled"])
    app.save_as()
    assert not picker.called


def test_map_search_named_address_and_empty_result_at_small_window(editor):
    app, _, root = editor
    root.geometry("1024x640")
    root.update()
    tree = widget(app.tab_map, ttk.Treeview)
    combo = widget(app.tab_map, ttk.Combobox)
    search = widget(app.tab_map, ttk.Entry)
    assert search.winfo_name() == "map_search"
    assert search.winfo_rootx() + search.winfo_width() <= root.winfo_rootx() + root.winfo_width()
    combo.set("с названием")
    combo.event_generate("<<ComboboxSelected>>")
    root.update()
    assert len(tree.get_children()) == 25
    search.insert(0, "фазы")
    root.update()
    assert set(tree.get_children()) == {"0x84772", "0x848B6", "0x849FA", "0x84C82",
                                        "0x8A370", "0x8A3C2"}
    search.delete(0, "end")
    search.insert(0, "ОБОРОТЫ хх")
    root.update()
    assert set(tree.get_children()) == {"0x8505E", "0x85152"}
    search.delete(0, "end")
    search.insert(0, "0X0008505e")
    root.update()
    assert tree.get_children() == ("0x8505E",)
    search.delete(0, "end")
    search.insert(0, "85152")
    root.update()
    assert tree.get_children() == ("0x85152",)
    combo.set("отличаются от стока")
    combo.event_generate("<<ComboboxSelected>>")
    root.update()
    assert not tree.get_children()
    right = app.tab_map.nametowidget(widget(app.tab_map, ttk.PanedWindow).panes()[1])
    assert "Совпадений" in widget(right, ttk.Label).cget("text")
    search.delete(0, "end")
    root.update()
    assert "отличий от заводских значений нет" in widget(right, ttk.Label).cget("text")


def test_map_search_decline_preserves_focused_draft_and_query(editor):
    app, m, root = editor
    tree = widget(app.tab_map, ttk.Treeview)
    search = widget(app.tab_map, ttk.Entry)
    value = m.stock[0] ^ 1
    cell = edit(app, "data", 0, value)
    search.insert(0, m.id)
    root.update()
    assert tree.selection() == (m.id,) and not gui.messagebox.askyesno.called
    gui.messagebox.askyesno.return_value = False
    search.insert("end", "z")
    root.update()
    assert search.get() == m.id and tree.selection() == (m.id,)
    assert gui.messagebox.askyesno.call_count == 1 and cell.get() == str(value)
    gui.messagebox.askyesno.return_value = True
    search.insert("end", "z")
    root.update()
    assert not tree.get_children() and app._ed is None


def test_review_separates_draft_and_undo_restores_overlapping_changes(editor):
    app, m, root = editor
    original = bytes(app.fw.data)
    for value in (m.stock[0] ^ 1, m.stock[0] ^ 2):
        edit(app, "data", 0, value)
        assert app._map_commit()
    edit(app, "data", 1, m.stock[1] ^ 1)
    app.nb.select(app.tab_changes)
    root.update()
    view = widget(app.tab_changes, tk.Text).get("1.0", "end")
    assert "Черновик" in view and view.count(f"Карта {m.id} ·") == 2
    assert view.count(f"0x{m.data:05X}   ") == 1
    app._undo()
    assert app._has_draft() and m.read(app.fw.data)[0] == m.stock[0] ^ 2
    edit(app, "data", 1, m.stock[1])
    app._undo()
    assert app.dirty and m.read(app.fw.data)[0] == m.stock[0] ^ 1
    app._undo()
    assert not app.dirty and bytes(app.fw.data) == original
    assert not app.fw.log and not app._history


def test_save_failure_keeps_undo_success_sets_new_baseline(editor, tmp_path, monkeypatch):
    app, m, _ = editor
    target = tmp_path / "edited.bin"
    monkeypatch.setattr(gui.filedialog, "asksaveasfilename", lambda **kw: str(target))
    edit(app, "data", 0, m.stock[0] ^ 1)
    assert app._map_commit()
    with monkeypatch.context() as temp:
        temp.setattr(app.fw, "save", Mock(side_effect=OSError("disk full")))
        app.save_as()
    assert app.dirty and len(app._history) == 1
    app.save_as()
    assert not app.dirty and not app._history
    edit(app, "data", 0, m.stock[0])
    assert app._map_commit()
    app._undo()
    assert bytes(app.fw.data) == target.read_bytes() and not app.dirty
    assert app.fw.verify_checksum()


def test_coolant_column_tracks_raw_axis_draft_including_invalid_text(editor):
    app, _, root = editor
    combo = widget(app.tab_map, ttk.Combobox)
    combo.set("температура ОЖ")
    combo.event_generate("<<ComboboxSelected>>")
    root.update()
    tree = widget(app.tab_map, ttk.Treeview)
    assert len(tree.get_children()) == 38 and tree.exists("0x8A3C2") and tree.exists("0x89B2D")
    tree.selection_set("0x898CA")
    root.update()
    label = app._ed["temperatures"][0]
    assert str(label.cget("text")) == "-35"
    edit(app, "x", 0, "invalid")
    assert label.cget("text") == "—"
    edit(app, "x", 0, 6)
    assert str(label.cget("text")) == "-34"
    assert app._ed["pending"]["x"][0] == 6


def test_curve_tracks_each_axis_and_never_draws_an_invalid_draft(editor):
    app, _, root = editor
    tree = widget(app.tab_map, ttk.Treeview)
    tree.selection_set("0x8505E")
    root.update()
    ed = app._ed
    m = ed["map"]
    original = bytes(app.fw.data)
    button = widget(ed["box"], ttk.Button, "graph")
    button.invoke()
    root.update()
    graph = ed["graph"]
    assert graph.offset == 40 and graph.lines[2].values == m.rpm_peer.stock
    edit(app, "data", 1, m.stock[1] + 1)
    edit(app, "x", 1, m.x.stock[1] + 1)
    root.update()
    assert graph.lines[-1].values[1] == m.stock[1] + 1
    assert graph.points[0] == graph.points[1]
    assert graph.points[-1][1][0] > graph.points[0][1][0]
    assert graph.points[-1][1][1] < graph.points[0][1][1]
    edit(app, "x", 1, m.x.stock[0])
    root.update()
    assert graph.by_index and "не возрастает" in graph.status.cget("text")
    edit(app, "x", 1, "invalid")
    root.update()
    assert len(graph.lines) == 3 and "скрыт" in graph.status.cget("text")
    edit(app, "x", 1, m.x.stock[1])
    graph.destroy()  # отложенная перерисовка ещё в очереди Tk
    button.invoke()
    root.update()
    assert len(ed["graph"].lines) == 4
    tree.selection_set("0x898CA")
    root.update()
    assert "graph" not in ed and bytes(app.fw.data) == original


def test_signed_factory_graph_follows_selected_row_and_rpm_columns(editor):
    app, _, root = editor
    combo = widget(app.tab_map, ttk.Combobox)
    combo.set("знаковые 2D")
    combo.event_generate("<<ComboboxSelected>>")
    root.update()
    tree = widget(app.tab_map, ttk.Treeview)
    assert len(tree.get_children()) == 5
    tree.selection_set("0x84772")
    root.update()
    ed = app._ed
    m = ed["map"]
    assert ed["closed"]
    widget(ed["box"], ttk.Button, "graph").invoke()
    root.update()
    graph = ed["graph"]
    assert graph.x_label == "Y, об/мин"
    graph.rows.current(3)
    graph.rows.event_generate("<<ComboboxSelected>>")
    root.update()
    assert graph.lines[1].fixed_x == m.x.stock[3]
    assert graph.lines[1].values == m.stock[48:64]
    i = m.stock.index(min(m.stock))
    ed["entries"]["data"][i][0].event_generate("<Button-1>")
    root.update()
    assert (graph.row, graph.index) == divmod(i, 16)
    assert graph.lines[1].x == m.y.stock
    assert graph.lines[1].values[graph.index] == min(m.stock)


def test_scalar_only_undo_restores_checksum_and_saved_digest(editor, monkeypatch):
    path = Path(DIR) / "stock_public" / "I474GH05.bin"
    if not path.exists():
        pytest.skip("нет образа I474GH05")
    app, _, root = editor
    monkeypatch.setattr(gui.filedialog, "askopenfilename", lambda **kw: str(path))
    app.open_file()
    assert "Доступна правка" in app.lbl_info.cget("text")
    assert "768 КиБ" in app.lbl_info.cget("text")
    assert app.nb.select() == str(app.tab_summary)
    old = app.fw.sha256()
    app._touch("\n".join(app.fw.set_param("Ind_Vent", [93, 101])))
    app._refresh()
    app.nb.select(app.tab_changes)
    root.update()
    assert app.dirty and app.fw.verify_checksum()
    copied = Mock()
    monkeypatch.setattr(app, "clipboard_clear", Mock())
    monkeypatch.setattr(app, "clipboard_append", copied)
    for frame in app.tab_changes.winfo_children():
        for b in frame.winfo_children():
            if isinstance(b, ttk.Button) and "SHA-256" in b.cget("text"):
                b.invoke()
    copied.assert_called_once_with(old.upper())
    app._undo()
    assert not app.dirty and app.fw.sha256() == old
    assert app.fw.verify_checksum() and len(app.fw.params()) == 2


def test_old_comparison_cannot_overwrite_newly_opened_file(editor, tmp_path, monkeypatch):
    app, _, root = editor
    other = tmp_path / "other.bin"
    other.write_bytes(bytes(512))
    monkeypatch.setattr(gui.filedialog, "askopenfilename", Mock(side_effect=[STOCK, str(other)]))
    app.compare_file()
    root.update()
    window = widget(app, tk.Toplevel)
    app.open_file()
    root.update()
    assert app.path == str(other)
    report = tmp_path / "comparison.txt"
    monkeypatch.setattr(gui.filedialog, "asksaveasfilename", Mock(side_effect=[str(other), str(report)]))
    button = widget(window, ttk.Button, "export_report")
    button.invoke()
    assert "совпадает с прошивкой" in gui.messagebox.showerror.call_args.args[1]
    assert other.read_bytes() == bytes(512)
    button.invoke()
    text = report.read_text(encoding="utf-8")
    assert "I444GI04" in text and "Содержимое файлов совпадает" in text
    assert "История правок" in text and str(other) not in text


def test_compare_uses_file_snapshot_with_pending_and_applied_changes(editor, monkeypatch):
    app, m, root = editor
    root.geometry("1024x640")
    edit(app, "data", 0, m.stock[0] ^ 1)
    assert app._map_commit()
    field = edit(app, "data", 1, "invalid")
    monkeypatch.setattr(gui.filedialog, "askopenfilename", lambda **kw: STOCK)
    root.update()
    assert app.btn_compare.winfo_width() >= app.btn_compare.winfo_reqwidth()
    app.btn_compare.invoke()
    root.update()
    window = widget(app, tk.Toplevel)
    assert "Содержимое файлов совпадает" in widget(window, tk.Text).get("1.0", "end")
    assert "Несохранённые правки" in widget(window, ttk.Label).cget("text")
    window.destroy()
    assert app.dirty and app._has_draft() and field.get() == "invalid"
    assert not gui.messagebox.askyesno.called


def test_compare_long_report_shows_each_range_once(editor, tmp_path, monkeypatch):
    app, _, root = editor
    path = tmp_path / "changed.bin"
    changed = bytearray(app._saved)
    for i in range(0, 300, 2):
        changed[i] ^= 1
    path.write_bytes(changed)
    monkeypatch.setattr(gui.filedialog, "askopenfilename", lambda **kw: str(path))
    app.compare_file()
    root.update()
    window = widget(app, tk.Toplevel)
    body = widget(window, tk.Text)
    assert "0x0012A" not in body.get("1.0", "end")
    more = next(w for frame in window.winfo_children() for w in frame.winfo_children()
                if isinstance(w, ttk.Button) and "ещё" in w.cget("text"))
    more.invoke()
    root.update()
    rows = body.get("1.0", "end").splitlines()
    assert [r for r in rows if r.startswith("0x")] == [f"0x{i:05X}" for i in range(0, 300, 2)]
    assert not more.winfo_exists()
    window.destroy()


def test_report_link_opens_saved_cells_and_two_file_graph(editor, tmp_path, monkeypatch):
    app, m, root = editor
    assert m.kind == "2D"
    b = core.Firmware.load(STOCK)
    i = m.cols + 2
    b.set_map(b.find_map(m.id), {"data": {i: m.stock[i] ^ 1}})
    target = tmp_path / "second.bin"
    b.save(target)
    monkeypatch.setattr(gui.filedialog, "askopenfilename", lambda **kw: str(target))
    app.compare_file()
    root.update()
    target.unlink()  # Отчёт и график обязаны использовать проверенный снимок.
    window = widget(app, tk.Toplevel)
    body = widget(window, tk.Text)
    start = body.tag_ranges(f"{m.id}_data")[0]
    body.see(start)
    root.update()
    x, y, _, _ = body.bbox(start)
    body.event_generate("<Motion>", x=x+2, y=y+2)
    body.event_generate("<Button-1>", x=x+2, y=y+2)
    root.update()
    detail = widget(window, gui.MapChanges)
    assert detail.pair.table.id == m.id
    row = detail.tree.item("0", "values")
    assert row[1] == "Строка 2, столбец 3"
    assert int(row[2]) == m.stock[i] and int(row[3]) == m.stock[i] ^ 1
    detail.plot()
    root.update()
    graph = detail.graph
    assert (graph.row, graph.index) == (1, 2)
    assert [s.values[2] for s in graph.lines] == [m.stock[i], m.stock[i] ^ 1]
    window.destroy()
    assert not graph.winfo_exists() and not app.dirty


def test_follow_map_link_keeps_draft_on_refusal_and_reveals_target_on_accept(editor):
    app, _, root = editor
    tree = widget(app.tab_map, ttk.Treeview)
    search = widget(app.tab_map, ttk.Entry, "map_search")
    combo = widget(app.tab_map, ttk.Combobox)
    combo.set("пропуски")
    combo.event_generate("<<ComboboxSelected>>")
    root.update()
    assert set(tree.get_children()) == {
        "0x87226", "0x87546", "0x86FD6", "0x870D6", "0x87326", "0x887F4", "0x87446"}
    search.insert(0, "86fd6")
    tree.selection_set("0x86FD6")
    root.update()
    edit(app, "data", 0, 50)
    widget(app.tab_map, ttk.Button, "details").invoke()
    root.update()
    details = app._ed["details"]
    links = widget(details, ttk.Treeview, "links")
    assert "общая ось X" in links.set("0x87446", "reason")
    assert "пропуски" in links.set("0x887F4", "reason")
    links.selection_set("0x87446")
    follow = widget(details, ttk.Button, "follow")
    gui.messagebox.askyesno.return_value = False
    follow.invoke()
    root.update()
    assert tree.selection() == ("0x86FD6",) and details.winfo_exists()
    assert search.get() == "86fd6" and combo.get() == "пропуски"
    assert app._ed["pending"]["data"] == {0: 50}
    gui.messagebox.askyesno.return_value = True
    follow.invoke()
    root.update()
    assert gui.messagebox.askyesno.call_count == 2
    assert not details.winfo_exists() and tree.selection() == ("0x87446",)
    assert not search.get() and combo.get() == "все"
    assert app._ed["map"].id == "0x87446" and not app._has_draft()
    assert app.fw.data[0x86FD6] == 51


def test_factory_curve_links_and_negative_values_in_read_only_filter(editor):
    app, _, root = editor
    combo = widget(app.tab_map, ttk.Combobox)
    tree = widget(app.tab_map, ttk.Treeview)
    combo.set("только просмотр")
    combo.event_generate("<<ComboboxSelected>>")
    root.update()
    assert len(tree.get_children()) == 11
    tree.selection_set("0x88D74")
    root.update()
    assert app._ed["entries"]["data"][5][0].get() == "-328" and app._ed["closed"]
    widget(app.tab_map, ttk.Button, "details").invoke()
    root.update()
    window = app._ed["details"]
    widget(window, ttk.Button, "follow").invoke()
    root.update()
    assert combo.get() == "только просмотр" and tree.selection() == ("0x88D80",)
    assert app._ed["closed"]


def test_factory_matrix_filter_and_profile_edit_remove_stale_graph(editor):
    app, _, root = editor
    path = Path(DIR) / "stock_public" / "I474GH05.bin"
    if not path.is_file():
        pytest.skip("нет заводского образа I474GH05")
    app.fw = core.Firmware.load(path)
    app.path = str(path)
    app._map_sel = "0x887F4"
    app._refresh(opening=True)
    app.nb.select(app.tab_map)
    root.update()
    combo = widget(app.tab_map, ttk.Combobox)
    combo.set("обороты по столбцам")
    combo.event_generate("<<ComboboxSelected>>")
    root.update()
    tree = widget(app.tab_map, ttk.Treeview)
    assert set(tree.get_children()) == {m.id for m in app.fw.map_catalog().maps if m.y and m.y.unit == "об/мин"}
    assert app._ed["closed"] and app._ed["map"].data == 0x887F4
    widget(app.tab_map, ttk.Button, "graph").invoke()
    root.update()
    graph = app._ed["graph"]
    assert "об/мин" in graph.x_label
    app.fw.set_param("Ind_Vent", [93, 101])
    app._refresh()
    root.update()
    assert app._ed is None and not graph.winfo_exists()
    assert "точном заводском файле" in widget(app.tab_map, ttk.Label).cget("text")


def test_factory_rpm_profile_switches_between_paired_and_single_curves(editor):
    app, _, root = editor
    for name, key, count in (("I474GH05", "0x84C5E", 2), ("I414DB02", "0x85152", 1)):
        path = Path(DIR) / "stock_public" / (name + ".bin")
        if not path.is_file():
            pytest.skip(f"нет образа {name}")
        app.fw = core.Firmware.load(path)
        app.path = str(path)
        app._map_sel = key
        app._refresh(opening=True)
        app.nb.select(app.tab_map)
        root.update()
        combo = widget(app.tab_map, ttk.Combobox)
        tree = widget(app.tab_map, ttk.Treeview)
        for mode, size in (("роль по коду", 6 + count), ("температура ОЖ", count)):
            assert mode in combo["values"]
            combo.set(mode)
            combo.event_generate("<<ComboboxSelected>>")
            root.update()
            assert len(tree.get_children()) == size
        assert app._ed["closed"] and app._ed["map"].id == key
        widget(app.tab_map, ttk.Button, "graph").invoke()
        root.update()
        graph = app._ed["graph"]
        assert graph.unit == "об/мин" and "°C" in graph.x_label
        assert (graph.peer_values is not None) == (count == 2)


def test_prototype_opens_on_readonly_grids_with_factory_checksum_discrepancy(editor):
    app, _, root = editor
    path = Path(DIR) / "stock_public" / "I414DA01.bin"
    if not path.is_file():
        pytest.skip("нет образа I414DA01")
    app.fw = core.Firmware.load(path)
    app.path = str(path)
    app._map_sel = "0x86EF4"
    app._refresh(opening=True)
    root.update()
    assert app.nb.select() == str(app.tab_summary)
    widget(app.tab_summary, ttk.Button, "manual_maps").invoke()
    root.update()
    assert app.nb.select() == str(app.tab_map)
    text = app.lbl_info.cget("text")
    assert "I414DA01 по описи" in text and "0x862B" in text and "0x2AF9" in text
    assert "заводском образе" in text
    assert app.btn_save.instate(["disabled"]) and app._ed["closed"]
    assert app._ed["map"].shape == (6, 7)
    tree = widget(app.tab_map, ttk.Treeview)
    assert len(tree.get_children()) == 132
    combo = widget(app.tab_map, ttk.Combobox)
    assert "расход воздуха PID 10" in combo.cget("values")
    combo.set("расход воздуха PID 10")
    combo.event_generate("<<ComboboxSelected>>")
    root.update()
    assert len(tree.get_children()) == 9
    tree.selection_set("0x87DCD")
    root.update()
    assert app._ed["pid_labels"][-1].cget("text") == "27.18"
    assert app._ed["entries"]["x"][6][0].get() == "3600"
    tree.selection_set("0x86F48")
    root.update()
    grid = app._ed["entries"]["y"][0][0].master
    assert grid.grid_slaves(row=1, column=6)[0].cget("text") == "30.55"
    assert "нагрузка PID 04" in combo.cget("values")
    combo.set("нагрузка PID 04")
    combo.event_generate("<<ComboboxSelected>>")
    root.update()
    assert len(tree.get_children()) == 36 and "0x847EC" not in tree.get_children()
    combo.set("без названия")
    combo.event_generate("<<ComboboxSelected>>")
    root.update()
    assert tree.get_children() == ("0x85D4C",)
    assert "Не установлено" in tree.set("0x85D4C", "name")
    combo.set("все")
    combo.event_generate("<<ComboboxSelected>>")
    search = widget(app.tab_map, ttk.Entry, "map_search")
    pedal = {"0x890CA", "0x8AF60"}
    for query, matches in (("педаль", pedal | {"0x8B638", "0x8B4CA", "0x87A9E", "0x8900A"}), ("E00DC9", pedal), ("P2122", pedal),
                           ("Р2138", pedal | {"0x8B638"}), ("p2135", {"0x89272", "0x893F2"})):
        search.insert(0, query)
        root.update()
        assert set(tree.get_children()) == matches
        search.delete(0, "end")
    for query, match in (("0x832FA", "0x87C1E"), ("C40618", "0x87C1E"), ("E00D24", "0x85D4C")):
        search.insert(0, query)
        root.update()
        assert tree.get_children() == (match,)
        search.delete(0, "end")
    combo.set("роль по коду")
    combo.event_generate("<<ComboboxSelected>>")
    root.update()
    assert len(tree.get_children()) == 131
    assert {"0x84B4C", "0x84C4C", "0x84F4C", "0x8564C", "0x85C4C", "0x88BA2", "0x8B4CA",
            "0x86D44", "0x864A5", "0x86F90"} <= set(tree.get_children())
    assert tree.set("0x8B4CA", "name").endswith("E00732")
    assert "Вес события" in tree.set("0x88BA2", "name")
    combo.set("знаковые 2D")
    combo.event_generate("<<ComboboxSelected>>")
    root.update()
    assert set(tree.get_children()) == {m.id for m in app.fw.map_catalog().maps
                                       if m.y and m.dtype in ("s8", "s16")}
    tree.selection_set("0x893F2")
    root.update()
    assert app._ed["entries"]["data"][0][0].get() == "-500"
    widget(app.tab_map, ttk.Button, "graph").invoke()
    root.update()
    graph = app._ed["graph"]
    graph.follow("data", 5 * 8)
    root.update()
    assert graph.lines[0].values[0] == -2500 and app._ed["closed"]
    graph.destroy()
    combo.set("как в I444GI04")
    combo.event_generate("<<ComboboxSelected>>")
    root.update()
    assert len(tree.get_children()) == 46
    widget(app.tab_map, ttk.Entry, "map_search").insert(0, "87446")
    root.update()
    assert tree.get_children() == ("0x85D4C",)
    app.nb.select(app.tab_par)
    widget(app.tab_par, ttk.Button, "limit_curve").invoke()
    root.update()
    assert app.nb.select() == str(app.tab_map)
    assert tree.selection() == ("0x8B4CA",) and app._ed["map"].id == "0x8B4CA"
    assert app._ed["closed"] and not app.dirty
    widget(app.tab_map, ttk.Button, "graph").invoke()
    root.update()
    graph = app._ed["graph"]
    assert graph.unit == "об/мин" and graph.lines[0].x[-1] == 50000
    assert graph.lines[0].values[1] == 2200 and not graph.offset
    combo.set("температура ОЖ")
    combo.event_generate("<<ComboboxSelected>>")
    root.update()
    assert set(tree.get_children()) == {
        "0x8BB3F", "0x86F90", "0x89D70", "0x865F1", "0x87E2D", "0x86681", "0x86E9A",
        "0x89768", "0x87092", "0x8B854", "0x87A8E", "0x87C06", "0x8B792", "0x8798E", "0x8B6E2",
        "0x869B8", "0x86972", "0x86E38", "0x87D76", "0x8B914", "0x8B326", "0x8B28A", "0x8A534",
        "0x87072", "0x828A2", "0x877EE", "0x892F2"}
    app.nb.select(app.tab_par)
    widget(app.tab_par, ttk.Button, "sensor_curve").invoke()
    root.update()
    assert tree.selection() == ("0x86F90",)
    widget(app.tab_map, ttk.Button, "graph").invoke()
    root.update()
    graph = app._ed["graph"]
    assert graph.unit == "°C" and not graph.offset
    assert graph.lines[0].x[2] == 64 and graph.lines[0].values[2] == 106
    assert graph.lines[0].values[-1] == -40 and not app.dirty
    combo.set("взвешенная поправка")
    combo.event_generate("<<ComboboxSelected>>")
    root.update()
    assert set(tree.get_children()) == {"0x89D70", "0x89DF0", "0x8534C"}
    tree.selection_set("0x89D70")
    root.update()
    widget(app.tab_map, ttk.Button, "graph").invoke()
    root.update()
    graph = app._ed["graph"]
    assert graph.offset == 40 and graph.lines[0].values[-1] == -11
    assert graph.lines[0].x[-1] - graph.offset == 115 and app._ed["closed"]


def test_prototype_rpm_axis_switch_retains_cell_in_rectangular_grid(editor):
    app, _, root = editor
    path = Path(DIR) / "stock_public" / "I414DA01.bin"
    if not path.is_file():
        pytest.skip("нет образа I414DA01")
    app.path = str(path)
    app.fw = core.Firmware.load(path)
    app._map_sel = "0x86265"
    app._refresh(opening=True)
    app.nb.select(app.tab_map)
    root.update()
    tree = widget(app.tab_map, ttk.Treeview)
    combo = widget(app.tab_map, ttk.Combobox)
    combo.set("обороты по строкам")
    combo.event_generate("<<ComboboxSelected>>")
    root.update()
    assert set(tree.get_children()) == {"0x86265", "0x86325", "0x86D44", "0x867A2", "0x86822", "0x89D28"}
    m = app._ed["map"]
    assert m.shape == (16, 12)
    grid = app._ed["entries"]["data"][0][0].master
    assert grid.grid_slaves(row=1, column=1)[0].cget("text") == "6.27"
    assert int(app._ed["entries"]["data"][0][0].grid_info()["row"]) == 2
    widget(app.tab_map, ttk.Button, "graph").invoke()
    root.update()
    graph = app._ed["graph"]
    graph.follow("data", 15*12 + 7)
    graph.direction.current(1)
    graph.direction.event_generate("<<ComboboxSelected>>")
    root.update()
    assert (graph.row, graph.index) == (7, 15)
    assert graph.x_label == "X, об/мин" and graph.lines[1].x == m.x.stock
    assert graph.lines[1].values == m.stock[7::12]
    assert len(graph.rows["values"]) == 12
    graph.follow("x", 14)
    graph.rows.current(11)
    graph.rows.event_generate("<<ComboboxSelected>>")
    root.update()
    assert graph.lines[1].values[graph.index] == m.stock[14*12+11]
    graph.direction.current(0)
    graph.direction.event_generate("<<ComboboxSelected>>")
    root.update()
    assert (graph.row, graph.index) == (14, 11)
    assert graph.lines[1].values == m.stock[14*12:15*12]
    assert not app.dirty


def test_long_readonly_description_leaves_room_for_cell_values(editor):
    app, _, root = editor
    path = Path(DIR) / "stock_public" / "I414DA01.bin"
    if not path.is_file():
        pytest.skip("нет образа I414DA01")
    app.path = str(path)
    app.fw = core.Firmware.load(path)
    app._map_sel = "0x890CA"
    root.geometry("900x600")
    app._refresh(opening=True)
    app.nb.select(app.tab_map)
    root.update()
    ed = app._ed
    app._select_cell("data", 0)
    root.update()
    more = widget(app.tab_map, ttk.Button, "map_description")
    note = widget(app.tab_map, ttk.Label, "map_note")
    hint = ed["comparison"]
    assert hint.winfo_ismapped() and hint.winfo_height() >= hint.winfo_reqheight()
    assert "53" in hint.cget("text") and ed["canvas"].winfo_height() >= 30
    if more.winfo_ismapped():  # The available space depends on the platform font.
        assert not note.winfo_ismapped()
        more.invoke()
        assert ed["map"].note in gui.messagebox.showinfo.call_args.args[1]
    else:
        assert note.winfo_ismapped()
    root.geometry("1200x820")
    root.update()
    assert note.winfo_ismapped() and not more.winfo_ismapped()
    assert ed["selection"] == ("data", 0)


def test_search_opens_long_prototype_result_and_wraps_to_pane(editor):
    app, _, root = editor
    path = Path(DIR) / "stock_public" / "I414DA01.bin"
    if not path.is_file():
        pytest.skip("нет образа I414DA01")
    root.geometry("1024x640")
    app.path = str(path)
    app.fw = core.Firmware.load(path)
    app._map_sel = None
    app._refresh(opening=True)
    app.nb.select(app.tab_map)
    root.update()
    tree = widget(app.tab_map, ttk.Treeview)
    search = widget(app.tab_map, ttk.Entry, "map_search")
    search.focus_force()
    search.insert(0, "0x88BA2")
    root.update()
    assert tree.get_children() == ("0x88BA2",)
    search.event_generate("<Return>")
    root.update()
    m = app._ed["map"]
    assert m.id == "0x88BA2" and tree.focus() == m.id and tree.focus_get() == tree
    caption = widget(app.tab_map, ttk.Label, "map_title")
    assert m.id in caption.cget("text") and m.title in caption.cget("text")
    assert float(tree.xview()[1]) < 1
    tree.xview_moveto(1)
    root.update()
    assert tree.xview()[1] == pytest.approx(1, abs=0.002)
    pw = widget(app.tab_map, ttk.PanedWindow)
    head = caption.master
    for sash in (510, 350):
        pw.sashpos(0, sash)
        root.update()
        assert int(str(caption.cget("wraplength"))) == head.winfo_width() - 4
        assert caption.winfo_reqwidth() <= head.winfo_width()
        assert caption.winfo_height() >= caption.winfo_reqheight()
        assert any(m.note in label.cget("text") and label.winfo_reqwidth() <= head.winfo_width()
                   for label in head.winfo_children() if isinstance(label, ttk.Label))
    search.delete(0, "end")
    search.insert(0, "нет такого адреса")
    search.focus_force()
    root.update()
    search.event_generate("<Return>")
    root.update()
    assert app._ed is None and not tree.selection()

    search.delete(0, "end")
    search.insert(0, "порог")
    root.update()
    first, second, *_ = tree.get_children()
    search.event_generate("<Down>")
    root.update()
    assert app._ed["map"].id == first
    tree.event_generate("<Down>")
    root.update()
    assert app._ed["map"].id == second

def test_prototype_saved_and_current_coolant_keep_the_selected_cell(editor):
    app, _, root = editor
    path = Path(DIR) / "stock_public" / "I414DA01.bin"
    if not path.is_file():
        pytest.skip("нет образа I414DA01")
    app.path = str(path)
    app.fw = core.Firmware.load(path)
    app._map_sel = "0x865F1"
    app._refresh(opening=True)
    app.nb.select(app.tab_map)
    root.update()
    ed = app._ed
    assert ed["closed"] and [str(t.cget("text")) for t in ed["temperatures"]][::5] == ["-30", "0", "85"]
    cell = ed["entries"]["data"][5][0]
    assert cell.get() == "36" and cell.grid_info()["column"] == 7
    assert ed["entries"]["y"][5][0].grid_info()["column"] == 7
    widget(app.tab_map, ttk.Button, "graph").invoke()
    root.update()
    graph = ed["graph"]
    graph.follow("data", 5)
    root.update()
    assert "сейчас" in graph.x_label and graph.offset == 40
    assert graph.lines[0].values[graph.index] == 36
    graph.direction.current(1)
    graph.direction.event_generate("<<ComboboxSelected>>")
    root.update()
    assert "ранее" in graph.x_label and graph.offset == 40
    assert (graph.row, graph.index) == (5, 0)
    assert graph.lines[0].values[graph.index] == 36 and not app.dirty

def test_prototype_intake_and_throttle_units_follow_the_selected_signal(editor):
    app, _, root = editor
    path = Path(DIR) / "stock_public" / "I414DA01.bin"
    if not path.is_file():
        pytest.skip("нет образа I414DA01")
    app.path = str(path)
    app.fw = core.Firmware.load(path)
    app._refresh(opening=True)
    app.nb.select(app.tab_map)
    root.update()
    tree = widget(app.tab_map, ttk.Treeview)
    combo = widget(app.tab_map, ttk.Combobox)

    def open_graph(key):
        tree.selection_set(key)
        root.update()
        widget(app.tab_map, ttk.Button, "graph").invoke()
        root.update()
        return app._ed["graph"]

    combo.set("температура впуска")
    combo.event_generate("<<ComboboxSelected>>")
    root.update()
    assert set(tree.get_children()) == {"0x89D70", "0x86FB1", "0x8798E", "0x87EFA", "0x89D28"}
    graph = open_graph("0x89D28")
    assert graph.x_label == "Y, впуск °C" and graph.offset == 40
    assert graph.rows.get() == "1 · 600"
    graph.direction.current(1)
    graph.direction.event_generate("<<ComboboxSelected>>")
    root.update()
    assert graph.rows.get() == "1 · 0 °C" and graph.rows["values"][-1] == "6 · 80 °C"
    grid = app._ed["entries"]["y"][0][0].master
    assert grid.grid_slaves(row=1, column=1)[0].cget("text") == "0"
    graph = open_graph("0x87EFA")
    assert [str(label.cget("text")) for label in app._ed["temperatures"]] == ["-40", "-10", "20"]
    assert "впуск" in graph.x_label and graph.offset == 40
    graph = open_graph("0x86FB1")
    assert graph.unit == "°C" and graph.lines[0].values[9] == 75
    graph = open_graph("0x89D70")
    assert "ОЖ" in graph.x_label
    graph.direction.current(1)
    graph.direction.event_generate("<<ComboboxSelected>>")
    root.update()
    assert "впуск" in graph.x_label and graph.offset == 40
    combo.set("дроссель")
    combo.event_generate("<<ComboboxSelected>>")
    root.update()
    assert set(tree.get_children()) == {
        "0x85B4C", "0x868A2", "0x87C1E", "0x87C7E", "0x867A2", "0x86822",
        "0x8554C", "0x84D4C", "0x8504C", "0x8514C", "0x88AA2"}
    graph = open_graph("0x867A2")
    assert graph.throttle and graph.axis == "Y" and "дроссель %" in graph.x_label
    grid = app._ed["entries"]["y"][0][0].master
    assert grid.grid_slaves(row=1, column=1)[0].cget("text") == "3.5"
    graph.direction.current(1)
    graph.direction.event_generate("<<ComboboxSelected>>")
    root.update()
    assert not graph.throttle and "об/мин" in graph.x_label
    assert graph.rows.get() == "1 · 3.5 %"
    graph = open_graph("0x87C1E")
    assert graph.unit == "%" and graph.lines[0].values[-1] == 20
    graph = open_graph("0x87C7E")
    assert graph.unit == "п.п." and graph.lines[0].values == [5.1] * 12
    graph = open_graph("0x85B4C")
    assert len(app._ed["entries"]["data"]) == 256
    assert app._ed["entries"]["data"][255][0].winfo_ismapped()
    graph.direction.current(1)
    graph.direction.event_generate("<<ComboboxSelected>>")
    root.update()
    assert "%" in graph.x_label and graph.lines[0].x[-1] == 255
    assert not app.dirty and app._ed["closed"]


def test_open_compared_cell_checks_source_and_reveals_shared_axes(editor, tmp_path, monkeypatch):
    app, initial, root = editor
    root.geometry("1024x640")
    b = core.Firmware.load(STOCK)
    m = b.find_map("0x86FD6")
    last = m.size - 1
    x, y = m.x.n - 1, m.y.n - 1
    b.set_map(m, {"x": {x: m.x.stock[x] + 1}, "y": {y: m.y.stock[y] + 1},
                  "data": {last: m.stock[last] + 1}})
    path = tmp_path / "second.bin"
    b.save(path)
    monkeypatch.setattr(gui.filedialog, "askopenfilename", lambda **kw: str(path))
    app.compare_file()
    root.update()
    report = widget(app, tk.Toplevel)
    opener = next(button for button in widget(report, ttk.Frame).winfo_children()
                  if isinstance(button, ttk.Button) and "ячейки" in button.cget("text"))
    opener.invoke()
    root.update()
    detail = widget(report, gui.MapChanges)
    detail.show(m.id, "data")
    saved = app._saved
    source_path = app.path
    app.nb.select(app.tab_map)
    search = widget(app.tab_map, ttk.Entry, "map_search")
    search.insert(0, initial.id)
    root.update()
    assert not widget(app.tab_map, ttk.Treeview).exists(m.id)
    edit(app, "data", 0, str(initial.stock[0] ^ 1))
    gui.messagebox.askyesno.return_value = False
    detail.editor_button.invoke()
    root.update()
    assert app._ed["map"].id == initial.id and app._has_draft()
    gui.messagebox.askyesno.return_value = True
    app.nb.select(app.tab_par)
    detail.editor_button.invoke()
    root.update()

    def visible(key, part, index):
        assert app.nb.select() == str(app.tab_map)
        ed = app._ed
        assert ed["map"].id == key and ed["selection"] == (part, index)
        entry = ed["entries"][part][index][0]
        assert root.focus_get() == entry
        canvas = ed["canvas"]
        left, top = canvas.canvasx(0), canvas.canvasy(0)
        assert left <= entry.winfo_x() <= left + canvas.winfo_width() - entry.winfo_width()
        assert top <= entry.winfo_y() <= top + canvas.winfo_height() - entry.winfo_height()

    visible(m.id, "data", last)
    assert search.get() == ""
    assert not app._has_draft()
    # Moving between positions of the same map keeps an existing draft.
    edit(app, "data", 0, str(m.stock[0] + 1))
    gui.messagebox.askyesno.reset_mock()
    detail.show(m.id, "y")
    detail.editor_button.invoke()
    root.update()
    visible(m.id, "y", y)
    assert app._has_draft()
    gui.messagebox.askyesno.assert_not_called()

    peer = next(k for k, pair in detail.pairs.items() if k != m.id and
                any(c.part == "x" and c.address == m.x.addr + x*m.x.width for c in pair.changes))
    detail.show(peer, "x")
    detail.editor_button.invoke()
    root.update()
    visible(peer, "x", x)
    assert app._saved == saved and bytes(app.fw.data) == saved and app.path == source_path
    # Same software ID and catalogue still do not identify the report's source.
    app.fw.data[100] ^= 1
    app.nb.select(app.tab_par)
    detail.show(m.id, "data")
    detail.editor_button.invoke()
    root.update()
    assert app.nb.select() == str(app.tab_par) and app._ed["map"].id == peer
    assert "файла А" in str(gui.messagebox.showinfo.call_args)
    app.fw = core.Firmware.load(path)
    app.path = str(path)
    app._refresh(opening=True)
    app.nb.select(app.tab_par)
    detail.editor_button.invoke()
    root.update()
    assert app.nb.select() == str(app.tab_par) and app._saved != saved


def test_offset_opens_word_and_shared_axis_with_draft_protection(editor):
    app, _, root = editor
    root.geometry("1024x640")
    app._navigate_map("0x8505E")
    root.update()
    ed = app._ed
    m = ed["map"]
    search = widget(app.tab_map, ttk.Entry, "map_search")
    tree = widget(app.tab_map, ttk.Treeview)
    last = m.size - 1
    ed["entries"]["data"][0][0].draft_value.set(str(m.stock[0] + 1))

    def query(s):
        search.focus_force()
        search.delete(0, "end")
        search.insert(0, s)
        root.update()

    query(f"0x{m.data + m.width * m.size - 1:08X}")
    search.event_generate("<Return>")
    root.update()
    assert app._ed is ed and ed["selection"] == ("data", last)
    entry = ed["entries"]["data"][last][0]
    canvas = ed["canvas"]
    assert root.focus_get() == entry
    assert canvas.canvasy(0) <= entry.winfo_y() <= canvas.canvasy(0) + canvas.winfo_height() - entry.winfo_height()
    assert app._has_draft()

    node = 2
    offset = m.x.addr + node * m.x.width
    query(f"@0X{offset:08X}")
    assert {m.id, "0x85152"} <= set(tree.get_children())
    widget(app.tab_map, ttk.Button, "to_x").invoke()
    root.update()
    assert ed["selection"] == ("x", node)
    assert f"0x{offset:05X}" in ed["comparison"].cget("text")
    gui.messagebox.askyesno.assert_not_called()

    other = app.fw.find_map("0x86FD6")
    query(f"@{other.data + 3:X}")
    assert not tree.exists(m.id) and app._ed is ed
    gui.messagebox.askyesno.return_value = False
    search.event_generate("<Return>")
    root.update()
    assert app._ed is ed and app._has_draft() and not tree.selection()
    gui.messagebox.askyesno.assert_called_once()
    gui.messagebox.askyesno.return_value = True
    search.focus_force()
    search.event_generate("<Return>")
    root.update()
    assert app._ed["map"].id == other.id and app._ed["selection"] == ("data", 3)
    assert other.x.width == 2
    query(f"@{other.x.addr + 2*node + 1:X}")
    assert len(tree.get_children()) > 1
    widget(app.tab_map, ttk.Button, "to_x").invoke()
    root.update()
    assert app._ed["selection"] == ("x", node)
    assert f"0x{other.x.addr + 2*node:05X}" in app._ed["comparison"].cget("text")


def test_strict_file_offsets_exclude_ram_and_call_addresses(editor):
    app, _, root = editor
    path = Path(DIR) / "stock_public" / "I414DA01.bin"
    if not path.is_file():
        pytest.skip("нет I414DA01")
    app.path = str(path)
    app.fw = core.Firmware.load(path)
    app._map_sel = None
    app._refresh(opening=True)
    app.nb.select(app.tab_map)
    search = widget(app.tab_map, ttk.Entry, "map_search")
    tree = widget(app.tab_map, ttk.Treeview)
    for text, key in (("C40618", "0x87C1E"), ("@C40618", None),
                      ("E00D24", "0x85D4C"), ("@E00D24", None),
                      ("@0x", None), ("@xyz", None)):
        search.delete(0, "end")
        search.insert(0, text)
        root.update()
        if key:
            assert key in tree.get_children()
        else:
            assert not tree.get_children()


def test_csv_offset_arrows_preview_each_map_without_taking_focus(editor):
    app, _, root = editor
    path = Path(DIR) / "stock_public" / "I414DA01.bin"
    if not path.is_file():
        pytest.skip("нет I414DA01")
    app.path = str(path)
    app.fw = core.Firmware.load(path)
    app._map_sel = None
    app._refresh(opening=True)
    app.nb.select(app.tab_map)
    root.geometry("1024x640")
    root.update()
    tree = widget(app.tab_map, ttk.Treeview)
    search = widget(app.tab_map, ttk.Entry, "map_search")
    search.focus_force()
    search.insert(0, "@0x00087B31")
    root.update()
    keys = tree.get_children()
    assert len(keys) == 7
    search.event_generate("<Down>")
    for n, key in enumerate(keys):
        if n:
            tree.event_generate("<Down>")
        root.update()
        ed = app._ed
        assert ed["map"].id == key and tree.selection() == (key,)
        assert ed.get("selection") == ("x", 0)
        assert "0x87B30 · Ось X, строка 1" in ed["comparison"].cget("text")
        assert root.focus_get() == tree
    tree.event_generate("<Up>")
    root.update()
    assert app._ed["map"].id == keys[-2] and root.focus_get() == tree
    tree.event_generate("<Return>")
    root.update()
    assert root.focus_get() == app._ed["entries"]["x"][0][0]


def test_offset_preview_scrolls_late_shared_axis_and_respects_cancel(editor):
    app, _, root = editor
    root.geometry("1024x640")
    app._navigate_map("0x86FD6")
    root.update()
    ed = app._ed
    m = ed["map"]
    last = m.x.n - 1
    address = m.x.addr + m.x.width * last + 1
    edited = edit(app, "data", 0, m.stock[0] + 1)
    search = widget(app.tab_map, ttk.Entry, "map_search")
    tree = widget(app.tab_map, ttk.Treeview)
    search.focus_force()
    search.insert(0, f"@0x{address:08X}")
    root.update()
    assert app._ed is ed and root.focus_get() == search
    assert ed["selection"] == ("x", last) and ed["pending"]["data"][0] == m.stock[0] + 1
    keys = tree.get_children()
    other = next(key for key in keys if key != m.id)
    gui.messagebox.askyesno.return_value = False
    tree.focus_force()
    tree.selection_set(other)
    root.update()
    assert app._ed is ed and tree.selection() == (m.id,) and root.focus_get() == tree
    assert str(edited.get()) == str(m.stock[0] + 1)
    gui.messagebox.askyesno.assert_called_once()
    gui.messagebox.askyesno.return_value = True
    tree.selection_set(other)
    root.update()
    ed = app._ed
    assert ed["map"].id == other and ed["selection"] == ("x", last) and root.focus_get() == tree
    entry = ed["entries"]["x"][last][0]
    cv = ed["canvas"]
    assert str(entry.cget("relief")) == "solid"
    assert cv.canvasy(0) > 0
    assert cv.canvasy(0) <= entry.winfo_y() <= cv.canvasy(0) + cv.winfo_height() - entry.winfo_height()
    search.delete(0, "end")
    root.update()
    assert str(entry.cget("relief")) == "flat"
    assert bytes(app.fw.data) == app._saved


def test_slice_list_reverts_to_image_when_axis_draft_is_invalid(editor):
    app, m, root = editor
    widget(app._ed["box"], ttk.Button, "graph").invoke()
    root.update()
    graph = app._ed["graph"]
    old = graph.rows["values"][0]
    edit(app, "x", 0, m.x.stock[0] + 1)
    root.update()
    assert graph.rows["values"][0].startswith(old + " → ")
    assert "черновик" in graph.rows["values"][0]
    edit(app, "x", 0, "bad")
    root.update()
    assert graph.rows["values"][0] == old and "скрыт" in graph.status.cget("text")


def test_shared_range_navigation(editor):
    app, _, root = editor
    path = Path(DIR) / "stock_public" / "I414DA01.bin"
    if not path.exists():
        pytest.skip("нет I414DA01")
    app.path = str(path)
    app.fw = core.Firmware.load(path)
    app._map_sel = None
    app._refresh(opening=True)
    app.nb.select(app.tab_map)
    root.geometry("1024x640")
    root.update()
    tree = widget(app.tab_map, ttk.Treeview)
    search = widget(app.tab_map, ttk.Entry, "map_search")
    search.focus_force()
    search.insert(0, "@0x00087B31-0x00087B34")
    root.update()
    keys = tree.get_children()
    assert len(keys) == 7
    search.event_generate("<Down>")
    for n, key in enumerate(keys):
        if n:
            tree.event_generate("<Down>")
        root.update()
        assert tree.set(key, "hit") == "3 · Ось X · 1"
        assert app._ed["map"].id == key and app._ed["selection"] == ("x", 0)
        assert root.focus_get() == tree
    search.delete(0, "end")
    search.insert(0, "@87B31-FFFFFFFF")
    root.update()
    assert not tree.get_children()
    panes = widget(app.tab_map, ttk.PanedWindow)
    details = panes.nametowidget(panes.panes()[1])
    assert "за пределами" in widget(details, ttk.Label).cget("text")


def test_range_keeps_draft_on_invalid_query_and_cancel(editor):
    app, _, root = editor
    app._navigate_map("0x86FD6")
    root.update()
    ed = app._ed
    m = ed["map"]
    edit(app, "data", 0, m.stock[0] + 1)
    search = widget(app.tab_map, ttk.Entry, "map_search")
    tree = widget(app.tab_map, ttk.Treeview)
    search.insert(0, f"@{m.x.addr:x}-")
    root.update()
    assert not tree.get_children() and app._has_draft()
    search.insert("end", f"{m.x.addr + m.x.width:x}")
    root.update()
    assert ed["selection"] == ("x", 0)
    other = next(key for key in tree.get_children() if key != m.id)
    gui.messagebox.askyesno.return_value = False
    tree.selection_set(other)
    root.update()
    assert app._ed is ed and tree.selection() == (m.id,)
    assert ed["pending"]["data"][0] == m.stock[0] + 1
    assert bytes(app.fw.data) == app._saved


def test_live_summary(editor, tmp_path, monkeypatch):
    from opencalib import capabilities

    app, _, root = editor
    root.geometry("1024x640")
    app.safety.set(True)
    app.nb.select(app.tab_summary)
    root.update()

    def check():
        state = capabilities.inspect(app.fw, protected=app.safety.get())
        labels = [c for c in app.tab_summary.winfo_children() if isinstance(c, ttk.Label)]
        assert all(line in [w.cget("text") for w in labels] for line in state.lines)
        assert app.btn_save.instate(["disabled"]) == (not state.can_save)
        for label in labels:
            assert label.winfo_rooty() + label.winfo_height() <= root.winfo_rooty() + root.winfo_height()
        return state

    initial = check()
    _, old = app.fw.read_param("Ind_Vent")
    app.fw.set_param("Ind_Vent", [None, old[1] + 1])
    app._touch("Изменение параметра")
    app._refresh()
    root.update()
    assert check().checksum_ok is False
    app._undo()
    root.update()
    assert check() == initial
    path = tmp_path / "unknown.bin"
    path.write_bytes(bytes(512))
    monkeypatch.setattr(gui.filedialog, "askopenfilename", lambda **kw: str(path))
    app.open_file()
    root.update()
    assert app.nb.select() == str(app.tab_summary)
    assert not check().can_save


def test_first_stage_action_is_one_undo_step(editor, monkeypatch):
    app, _, root = editor
    app.safety.set(True)
    app.nb.select(app.tab_summary)
    root.geometry("1024x640")
    root.update()
    action = widget(app.tab_summary, ttk.Button, "fan_scenario")
    assert action.winfo_ismapped() and action.winfo_rootx() + action.winfo_width() <= root.winfo_rootx() + 1024

    def confirmed(parent, image, original):
        assert parent is app and original == app._saved
        plan = gui.fan_scenario.preview(image, [None, 103], original)
        return Mock(result=plan.apply(image))

    monkeypatch.setattr(gui.fan_scenario, "FanScenarioDialog", confirmed)
    action.invoke()
    root.update()
    assert app.nb.select() == str(app.tab_changes)
    assert len(app._history) == 1 and app.dirty and app.fw.read_param("Ind_Vent")[1] == [98, 103]
    app._undo()
    assert not app.dirty and app.fw.data == app._saved


def test_changed_source_during_preview_keeps_draft(editor, tmp_path, monkeypatch):
    app, m, _ = editor
    source, output = tmp_path / "original.bin", tmp_path / "output.bin"
    source.write_bytes(app._saved)
    app.path = str(source)
    edit(app, "data", 0, m.stock[0] ^ 1)
    monkeypatch.setattr(gui.filedialog, "asksaveasfilename", lambda **kw: str(output))

    def changed(title, message):
        assert "Карт при открытии: 220 → 209" in message
        source.write_bytes(b"other file")
        return True

    gui.messagebox.askyesno.side_effect = changed
    app.save_as()
    assert not output.exists() and app._has_draft() and not app._history
    assert app.fw.data == app._saved and gui.messagebox.showerror.called


def test_post_write_failure_keeps_undo_and_reports_uncertain_copy(editor, tmp_path, monkeypatch):
    app, _, _ = editor
    app.fw.set_param("Ind_Vent", [None, 103])
    app._touch("Изменение параметра")
    snapshot = bytes(app.fw.data), list(app.fw.log)
    target = tmp_path / "copy.bin"
    monkeypatch.setattr(gui.filedialog, "asksaveasfilename", lambda **kw: str(target))
    monkeypatch.setattr(core.Firmware, "load", Mock(side_effect=OSError("lost disk")))
    app.save_as()
    assert target.is_file() and app.path != str(target)
    assert "сверка не прошла" in gui.messagebox.showerror.call_args.args[0]
    assert not gui.messagebox.showinfo.called and app.dirty
    assert (app.fw.data, app.fw.log) == snapshot
    app._undo()
    assert app.fw.data == app._saved and not app.dirty


def test_export_preserves_verified_snapshot_and_does_not_replay_log(editor, tmp_path, monkeypatch):
    app, _, root = editor
    target, report = tmp_path / "private.bin", tmp_path / "report.txt"
    app.fw.set_param("Ind_Vent", [None, 103])
    app._touch("PRIVATE JOURNAL", "Параметр · Ind_Vent")
    monkeypatch.setattr(gui.filedialog, "asksaveasfilename", lambda **kw: str(target))
    app.save_as()
    saved = target.read_bytes()
    app.fw.set_param("Ind_Vent", [None, 104])
    app._touch("Second operation")
    app.nb.select(app.tab_changes)
    root.update()
    btn = widget(app.tab_changes, ttk.Button, "export_report")
    btn.invoke()
    assert "отчёт не сохранён" in gui.messagebox.showerror.call_args.args[0]
    assert app.dirty and target.read_bytes() == saved
    monkeypatch.setattr(gui.filedialog, "asksaveasfilename", lambda **kw: str(report))
    btn.invoke()
    text = report.read_text(encoding="utf-8")
    assert "102 → 103 °C" in text and "220 → 209" in text and "повторно открыта" in text
    assert "Параметр · Ind_Vent" in text and "Изменено байтов: 3" in text
    assert "PRIVATE JOURNAL" not in text and "Second operation" not in text and str(tmp_path) not in text
    assert core.Firmware(saved).sha256().upper() in text and app.dirty
    app._undo()
    assert app.fw.data == saved


def test_inverse_field_and_draft(editor):
    from _images import C166_DIR

    app, _, root = editor
    path = Path(C166_DIR) / "I303CE05.bin"
    if not path.is_file():
        pytest.skip("нет I303CE05")
    app.fw = core.Firmware.load(path)
    app.path = str(path)
    app._map_sel = "0x68FCC"
    app._refresh(opening=True)
    app.nb.select(app.tab_map)
    root.geometry("1024x640")
    root.update()
    app._select_cell("data", 1)
    card = app._field_details()
    root.update()
    text = widget(card, tk.Text).get("1.0", "end")
    assert "дескриптор" in text and "Формат u16" in text and "0x68FF5 · узлы X 2" in text
    card.destroy()
    old = app._ed["shown"]["data"][1]
    edit(app, "data", 1, old + 1)
    win = app._preview_map_draft()
    root.update()
    assert "0x68FF5 · узлы X 2" in widget(win, tk.Text).get("1.0", "end")
    win.destroy()
    gui.messagebox.askyesno.return_value = False
    assert not app._map_commit() and app._has_draft()
    assert "0x68FF5 · узлы X 2" in gui.messagebox.askyesno.call_args.args[1]
    assert not app.fw.log and bytes(app.fw.data) == app._saved


def test_readonly_action_uses_same_report_and_preserves_state(editor):
    app, _, root = editor
    root.geometry("1024x640")
    app.nb.select(app.tab_summary)
    root.update()
    source = bytes(app.fw.data)
    old_guard = app.safety.get()
    action = widget(app.tab_summary, ttk.Button, "rpm_inspection")
    assert action.winfo_ismapped()
    assert action.winfo_rooty() + action.winfo_height() < root.winfo_rooty() + root.winfo_height()
    action.invoke()
    root.update()
    win = root.nametowidget(".rpm_report")
    body = widget(win, tk.Text)
    assert body.get("1.0", "end-1c") == m74.rpm_inspection(source)
    assert str(body.cget("state")) == "disabled"
    win.destroy()
    assert bytes(app.fw.data) == source and not app.fw.log and not app.dirty
    assert app.safety.get() == old_guard
    app.fw = core.Firmware(bytes(512))
    app._refresh(opening=True)
    assert widget(app.tab_summary, ttk.Button, "rpm_inspection") is None


def test_summary_routes_for_current_file_and_keeps_draft(editor, tmp_path, monkeypatch):
    app, m, root = editor
    root.geometry("1024x640")
    entry = edit(app, "data", 0, m.stock[0] ^ 1)
    app.nb.select(app.tab_summary)
    root.update()

    def button(name):
        return widget(app.tab_summary, ttk.Button, name)

    draft = button("back_to_draft")
    assert draft.winfo_ismapped()
    draft.invoke()
    root.update()
    assert app.nb.select() == str(app.tab_map) and app._has_draft() and entry.winfo_exists()
    app.nb.select(app.tab_summary)
    root.update()
    unknown = tmp_path / "unknown.bin"
    unknown.write_bytes(bytes(512))
    monkeypatch.setattr(gui.filedialog, "askopenfilename", lambda **kw: str(unknown))
    gui.messagebox.askyesno.return_value = False
    app.open_file()
    assert app._has_draft() and draft.winfo_ismapped()
    gui.messagebox.askyesno.return_value = True
    app.open_file()
    root.update()
    assert app.nb.select() == str(app.tab_summary) and not app._has_draft()
    assert not button("back_to_draft").winfo_ismapped()
    assert button("compare_file").winfo_ismapped()
    assert all(button(name) is None for name in ("manual_maps", "manual_params", "manual_raw",
                                                 "manual_functions", "manual_monitors", "fan_scenario"))
    path = Path(DIR) / "stock_public" / "I464SG03.bin"
    if not path.is_file():
        pytest.skip("нет I464SG03")
    monkeypatch.setattr(gui.filedialog, "askopenfilename", lambda **kw: str(path))
    app.open_file()
    root.update()
    assert app.nb.select() == str(app.tab_summary) and button("fan_scenario") is None
    for name, tab in (("manual_maps", app.tab_map), ("manual_params", app.tab_par),
                      ("review_changes", app.tab_changes)):
        target = button(name)
        assert target.winfo_ismapped() and target.winfo_rooty() + target.winfo_height() <= root.winfo_rooty() + 640
        target.invoke()
        assert app.nb.select() == str(tab)
        app.nb.select(app.tab_summary)
        root.update()


def test_summary_previews_saved_copy_without_path_or_confirmation(editor, monkeypatch):
    app, _, root = editor
    path = Path(DIR) / "stock_public" / "I464SG03.bin"
    if not path.exists():
        pytest.skip("нет I464SG03")
    app.path = str(path)
    app.fw = core.Firmware.load(path)
    app._refresh(opening=True)
    root.geometry("1024x640")
    root.update()
    monkeypatch.setattr(gui.filedialog, "asksaveasfilename", lambda **kw: pytest.fail("выбор файла"))
    button = widget(app.tab_summary, ttk.Button, "preview_save")
    assert button.winfo_ismapped()
    assert button.winfo_rootx() + button.winfo_width() < root.winfo_rootx() + 1024
    button.invoke()
    root.update()
    win = root.nametowidget(".save_report")
    text = widget(win, tk.Text).get("1.0", "end")
    assert "Исходный снимок · Контрольная сумма НЕ СОВПАДАЕТ" in text
    assert "Из них в полях КС: 4" in text and "Без привязки: 0" in text
    assert "Карт при открытии: 27 → 0" in text and "обороты и охлаждение" in text
    win.destroy()
    assert bytes(app.fw.data) == app._saved == path.read_bytes()
    assert not app.dirty and not app.fw.log and not app._history and app._handover is None
    gui.messagebox.askyesno.assert_not_called()
    for source in (Path(DIR) / "stock_public" / "I414DA01.bin", None):
        app.fw = core.Firmware.load(source) if source and source.is_file() else core.Firmware(bytes(512))
        app._refresh(opening=True)
        assert widget(app.tab_summary, ttk.Button, "preview_save") is None


def test_save_preview_accounts_for_valid_draft_and_rejects_invalid_without_losing_it(editor):
    app, m, root = editor
    entry = edit(app, "data", 0, m.stock[0] ^ 1)
    app.nb.select(app.tab_summary)
    root.update()
    original = bytes(app.fw.data)
    ed = app._ed
    snapshot = (app.path, app._saved, app._previous, app.dirty, list(app.fw.log), list(app._history),
                app._handover, app.safety.get(), app.nb.select())
    widget(app.tab_summary, ttk.Button, "preview_save").invoke()
    root.update()
    win = root.nametowidget(".save_report")
    text = widget(win, tk.Text).get("1.0", "end")
    assert f"В расчёт включён черновик {m.id} (ячеек: 1)" in text
    assert "до пересчёта КС: 1 байт" in text and "КС копии проверена" in text
    win.destroy()
    assert app._ed is ed and app._has_draft() and entry.get() == str(m.stock[0] ^ 1)
    assert snapshot == (app.path, app._saved, app._previous, app.dirty, app.fw.log, app._history,
                        app._handover, app.safety.get(), app.nb.select())
    assert bytes(app.fw.data) == original
    app.safety.set(True)
    widget(app.tab_summary, ttk.Button, "preview_save").invoke()
    assert "закрыт защитой доверия" in gui.messagebox.showerror.call_args.args[1]
    edit(app, "data", 0, "abc")
    widget(app.tab_summary, ttk.Button, "preview_save").invoke()
    assert "нужно целое" in gui.messagebox.showerror.call_args.args[1]
    assert app.nb.select() == str(app.tab_summary) and entry.get() == "abc"
    assert bytes(app.fw.data) == original and app._has_draft() and app._ed is ed
    assert app.safety.get() and not app.dirty and not app.fw.log and not app._history
    gui.messagebox.askyesno.assert_not_called()

def test_raw_byte_preview_under_protection_and_unlisted_addresses(editor):
    app, _, root = editor
    root.geometry("1024x640")
    app.safety.set(True)
    app.nb.select(app.tab_raw)
    root.update()
    def preview(addr, expected, value):
        for name, raw in (("addr", f"0x{addr:05X}"), ("expect", expected), ("value", value)):
            entry = widget(app.tab_raw, ttk.Entry, name)
            entry.delete(0, "end")
            entry.insert(0, raw)
        widget(app.tab_raw, ttk.Button, "raw_preview").invoke()
        root.update()
        win = root.nametowidget(".raw_report")
        apply = widget(win, ttk.Button, "apply_raw")
        if value:
            assert apply.instate(["disabled"])
        else:
            assert apply is None
        text = widget(win, tk.Text).get("1.0", "end")
        win.destroy()
        return text

    stock = bytes(app.fw.data)
    old = stock[0x8099C]
    assert "Таблица мониторов" in preview(0x8951E, "", "")
    text = preview(0x8099C, f"{old:02X}", f"{old ^ 1:02X}")
    assert "0x8099C" in text and "Включена защита" in text
    app.safety.set(False)
    assert "Ожидаемый байт" in preview(0x8099C, f"{old ^ 2:02X}", f"{old ^ 1:02X}")
    assert "экспертных групп" in preview(0x80073, f"{stock[0x80073]:02X}", "00")
    assert "монитор" in preview(0x8951E, f"{stock[0x8951E]:02X}", "00").lower()
    assert bytes(app.fw.data) == stock and not app.fw.log and not app.dirty
    from _images import C166_DIR
    related = Path(C166_DIR) / "I303CE05.bin"
    if not related.exists():
        pytest.skip("нет I303CE05")
    app.fw = core.Firmware.load(related)
    app._refresh(opening=True)
    app.nb.select(app.tab_raw)
    text = preview(0x68FCE, f"{app.fw.data[0x68FCE]:02X}", "01")
    assert "0x68FCC · ячейки 2" in text and "0x68FF5 · узлы X 2" in text
    app.fw = core.Firmware(bytes(512))
    app._refresh(opening=True)
    widget(app.tab_summary, ttk.Button, "inspect_byte").invoke()
    assert "0x00001 = 00" in preview(1, "", "")
    for name in ("expect", "value"):
        assert widget(app.tab_raw, ttk.Entry, name).instate(["disabled"])
    assert not app.fw.log and bytes(app.fw.data) == bytes(512)

def test_changed_raw_plan_reports_refusal_without_discarding_draft(editor):
    app, m, root = editor
    edit(app, "data", 0, m.stock[0] ^ 1)
    app.nb.select(app.tab_raw)
    for name, value in (("addr", "8099C"), ("expect", "00"), ("value", "01")):
        widget(app.tab_raw, ttk.Entry, name).insert(0, value)
    widget(app.tab_raw, ttk.Button, "raw_preview").invoke()
    root.update()
    win = root.nametowidget(".raw_report")
    app.fw.data[0x8099D] ^= 1
    before = bytes(app.fw.data)
    widget(win, ttk.Button, "apply_raw").invoke()
    assert "Повторите предпросмотр" in gui.messagebox.showerror.call_args.args[1]
    assert bytes(app.fw.data) == before and app._has_draft() and not app.fw.log and not app._history
    win.destroy()
