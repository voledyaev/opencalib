"""GUI и CLI находят одни и те же карты, включая строгие адресные совпадения."""
import re
from pathlib import Path

import pytest
from _images import DIR

from opencalib import cli, core, maps


@pytest.fixture
def image():
    path = Path(DIR) / "stock_public" / "I414DA01.bin"
    if not path.is_file():
        pytest.skip("нет I414DA01")
    return path


def ids(output):
    return set(re.findall(r"^\s*\S+\s+(0x[0-9A-F]+)\s+[12]D\s", output, re.MULTILINE))


def test_ui_and_cli_match_same_candidates(image, capsys):
    tk = pytest.importorskip("tkinter")
    from tkinter import ttk

    from test_gui_map_draft import widget

    from opencalib import gui

    try:
        root = tk.Tk()
    except tk.TclError as error:
        pytest.skip(str(error))
    try:
        app = gui.App(root)
        app.fw, app.path = core.Firmware.load(image), str(image)
        app._refresh(opening=True)
        box = widget(app.tab_map, ttk.Entry, "map_search")
        tree = widget(app.tab_map, ttk.Treeview)
        for query, expected in [
            (" Вес СоБыТия ", {"0x88BA2"}), ("Р2135", {"0x89272", "0x893F2"}),
            ("p2135", {"0x89272", "0x893F2"}), ("0x000832FA", {"0x87C1E"}),
            ("E00DFD", {"0x892F2", "0x87ECA"}), ("0xe00a3c", {"0x88002"}),
            ("C40618", {"0x87C1E"}), ("e00d24", {"0x85D4C"}), ("@e00d24", set()),
        ]:
            box.delete(0, "end")
            box.insert(0, query)
            root.update()
            assert set(tree.get_children()) == expected
            status = cli.main(["maps", str(image), "--search", query])
            assert status == (2 if query == "@e00d24" else 0)
            assert ids(capsys.readouterr().out) == expected
    finally:
        root.destroy()


def test_exact_word_search_does_not_match_suffix_or_longer_ram_literals(image):
    fw = core.Firmware.load(image)
    m = fw.find_map("0x85D4C")
    m.note = "Защита Р2135. Участок E00D24F; рабочий байт 0xE00D25."
    assert list(maps.search_maps([m], "p2135")) == [m.id]
    assert not maps.search_maps([m], "E00D24")
    assert list(maps.search_maps([m], "E00D25")) == [m.id]
    m.note = "Группы XP2135 и P21350"
    assert not maps.search_maps([m], "Р2135")


def test_search_offsets_and_other_filters(image, capsys):
    args = ["maps", str(image)]
    assert cli.main([*args, "--at", "0x00087B31"]) == 0
    plain = capsys.readouterr().out
    for extra in (["--search", "@0x00087B31"], ["--at", "87B31", "--search", "@87b31"]):
        assert cli.main([*args, *extra]) == 0
        assert capsys.readouterr().out == plain
    assert cli.main([*args, "--search", "00087B31"]) == 0
    numeric = capsys.readouterr().out
    assert ids(numeric) == ids(plain) and "байт 2 из 2" in numeric
    assert cli.main([*args, "--search", "0x87DDB", "--at", "87b31", "--kind", "1d"]) == 0
    assert ids(capsys.readouterr().out) == {"0x87DDB"}
    for query in ("", "  ", "@0x", "@invalid", "@ffffff"):
        assert cli.main([*args, "--search", query]) == 2
        assert capsys.readouterr().out.strip()
    assert cli.main([*args, "--search", "@87B31", "--at", "87B30"]) == 2
    assert "разные байты" in capsys.readouterr().out
    assert cli.main([*args, "--search", "Р2135", "--changed"]) == 0
    assert "нет совпадений" in capsys.readouterr().out
