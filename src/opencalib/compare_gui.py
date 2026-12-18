"""Inspect cell differences between two files independently of the map editor."""

import tkinter as tk
from tkinter import ttk

from . import maps, trust
from .curve import CurveWindow


class MapChanges(tk.Toplevel):
    def __init__(self, parent, report, open_cell=None):
        super().__init__(parent)
        self.title("Изменения в картах · А → Б")
        self.minsize(630, 340)
        self.bind("<Escape>", lambda _: self.destroy())
        self.open_cell = open_cell
        self.pairs = report.maps
        self.keys = list(self.pairs)
        self.names = {key: f"{key} · {pair.table.title}" if pair.table.name else key
                      for key, pair in self.pairs.items()}
        self.visible = self.keys
        self.positions = {}
        self.pair = None
        self.graph = None
        top = ttk.Frame(self, padding=10)
        top.pack(fill="x")
        top.columnconfigure(1, weight=1)
        ttk.Label(top, text="Название, адрес или @смещение").grid(row=0, column=0, sticky="w")
        self.query = tk.StringVar(master=self)
        self.search = ttk.Entry(top, textvariable=self.query)
        self.search.grid(row=0, column=1, sticky="ew", padx=8)
        self.count = ttk.Label(top, text=f"Карт: {len(self.keys)}")
        self.count.grid(row=0, column=2, sticky="w")
        ttk.Label(top, text="Изменённая карта").grid(row=1, column=0, sticky="w", pady=(5, 0))
        self.choice = ttk.Combobox(top, state="readonly", width=24, values=list(self.names.values()))
        self.choice.grid(row=1, column=1, sticky="ew", padx=8, pady=(5, 0))
        self.choice.bind("<<ComboboxSelected>>", self._choose)
        self.graph_button = ttk.Button(top, text="График А и Б…", command=self.plot)
        self.graph_button.grid(row=1, column=2, sticky="e", pady=(5, 0))
        self.caption = ttk.Label(self, wraplength=590, justify="left")
        self.caption.pack(anchor="w", padx=10, pady=(0, 5))
        footer = ttk.Frame(self, padding=8)
        footer.pack(side="bottom", fill="x")
        if open_cell:
            self.editor_button = ttk.Button(footer, text="К ячейке в редакторе", command=self._open_cell)
            self.editor_button.pack(side="right", padx=(6, 0))
        self.detail = ttk.Label(footer, wraplength=390 if open_cell else 590, justify="left")
        self.detail.pack(side="left", fill="x", expand=True)
        frame = ttk.Frame(self, padding=(10, 0))
        frame.pack(fill="both", expand=True)
        columns = [("Адрес", 86), ("Позиция", 192), ("Файл А", 84), ("Файл Б", 84),
                   ("Б − А", 76), ("Единицы", 92)]
        self.tree = ttk.Treeview(frame, columns=[c for c, _ in columns],
                                 height=14, selectmode="browse", show="headings")
        for name, width in columns:
            self.tree.heading(name, text=name)
            self.tree.column(name, width=width, minwidth=width,
                             anchor="e" if name in ("Файл А", "Файл Б", "Б − А") else "w")
        vs = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        hs = ttk.Scrollbar(frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=vs.set, xscrollcommand=hs.set)
        hs.pack(side="bottom", fill="x")
        vs.pack(side="right", fill="y")
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self._follow)
        self.tree.bind("<Double-1>", self.plot)
        self.tree.bind("<Return>", self.plot)

        self._query_trace = self.query.trace_add("write", self._filter)
        self.search.bind("<Return>", self._enter_result)

    def destroy(self):
        self.query.trace_remove("write", self._query_trace)
        super().destroy()

    def _enter_result(self, _event):
        if self.tree.selection():
            self.tree.focus_set()
        return "break"

    def _filter(self, *_):
        text = self.query.get().strip().casefold()
        address = maps.file_offset(text)
        self.visible = []
        self.positions = {}
        for key, pair in self.pairs.items():
            if address is not None and (fields := pair.table.fields_at(address)):
                for i, change in enumerate(pair.changes):
                    if (change.part, change.index) in fields:
                        self.positions[key] = i
                        break
            if key in self.positions or (not text.startswith("@") and
                                         (text in self.names[key].casefold() or address == pair.table.data)):
                self.visible.append(key)
        self.choice.configure(values=[self.names[k] for k in self.visible])
        self.count.configure(text=f"Карт: {len(self.visible)} из {len(self.keys)}")
        if self.visible:
            key = self.pair.table.id if self.pair and self.pair.table.id in self.visible else self.visible[0]
            self._display(key, self.positions.get(key, 0))
        else:
            self.choice.set("")
            self.choice.state(["disabled"])
            self.graph_button.state(["disabled"])
            if self.open_cell:
                self.editor_button.state(["disabled"])
            self.caption.configure(text="Нет совпадений среди изменённых карт и их позиций.")
            self.detail.configure(text="")
            self.tree.delete(*self.tree.get_children())
            self.pair = None
            if self.graph and self.graph.winfo_exists():
                self.graph.destroy()

    def _choose(self, _event):
        index = self.choice.current()
        if index >= 0:
            key = self.visible[index]
            self._display(key, self.positions.get(key, 0))
            self.tree.focus_set()

    def show(self, key, part=None):
        # A report link can target a map outside the current search.
        if self.query.get():
            self.query.set("")
        pair = self.pairs[key]
        index = next((i for i, item in enumerate(pair.changes) if item.part == part), 0)
        self._display(key, index)
        self.deiconify()
        self.lift()
        self.tree.focus_set()

    def _display(self, key, target):
        pair = self.pairs[key]
        self.choice.state(["!disabled"])
        self.graph_button.state(["!disabled"])
        if self.open_cell:
            self.editor_button.state(["!disabled"])
        self.choice.current(self.visible.index(key))
        if self.pair is not pair:
            if self.graph and self.graph.winfo_exists():
                self.graph.destroy()
            self.pair = pair
            m = pair.table
            label = m.title if m.name else f"{m.kind} · {m.dtype}"
            self.caption.configure(text=f"{key} · {label}   [{trust.LABEL[m.purpose_trust]}]")
            self.tree.delete(*self.tree.get_children())
            for i, change in enumerate(pair.changes):
                self.tree.insert("", "end", iid=str(i), values=change.columns())
        self.tree.selection_set(str(target))
        self.tree.focus(str(target))
        self.tree.see(str(target))
        self._follow()

    def _follow(self, _event=None):
        selected = self.tree.selection()
        if not selected:
            return
        change = self.pair.changes[int(selected[0])]
        text = self.pair.coordinates(change)
        if change.part != "data":
            shared = self.pair.table.shared[change.part]
            if shared:
                text += f"   ·   Ось используется ещё в {len(shared)} картах."
        self.detail.configure(text=text)
        if self.graph and self.graph.winfo_exists():
            self.graph.follow_change(change.part, change.index)

    def _open_cell(self):
        selected = self.tree.selection()
        if selected and self.pair:
            self.open_cell(self.pair.table.id, self.pair.changes[int(selected[0])])

    def plot(self, _event=None):
        if not self.pair:
            return
        if not self.graph or not self.graph.winfo_exists():
            self.graph = CurveWindow(self, comparison=self.pair)
        self._follow()
        self.graph.deiconify()
        self.graph.lift()
