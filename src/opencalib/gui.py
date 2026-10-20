"""Интерфейс Tk.

Ходит через тот же движок, что и командная строка: любое действие здесь --
это вызов core.Firmware, а не отдельная реализация. Кнопка, делающая
что-то своё, рано или поздно разойдётся с терминалом, и разойдётся молча.

Уровень доверия показывается цветом и пометкой у каждой позиции. Правка
непроверенного требует снятия галочки-предохранителя -- экранный аналог
--force в CLI.
"""

from __future__ import annotations

import os
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import __version__, checksum, core, dtc, maps, markup, trust

# Цвет по уровню доверия. Подобраны так, чтобы читаться и на светлой, и на
# тёмной теме системы: насыщенность важнее оттенка.
TRUST_COLOR = {
    trust.VERIFIED: "#1a7f37",
    trust.CHECKED: "#0969da",
    trust.UNVERIFIED: "#9a6700",
    trust.EXPERIMENTAL: "#bc4c00",
    trust.UNKNOWN: "#cf222e",
}


def _mark(level: str) -> str:
    return f"{trust.MARK.get(level, '?')} {trust.LABEL.get(level, level)}"


class App(ttk.Frame):
    def __init__(self, master: tk.Tk):
        super().__init__(master, padding=8)
        self.master.title(f"opencalib {__version__}")
        self.grid(sticky="nsew")
        master.columnconfigure(0, weight=1)
        master.rowconfigure(0, weight=1)
        self.columnconfigure(0, weight=1)
        self.rowconfigure(2, weight=1)

        self.fw: core.Firmware | None = None
        # Редактор карт: выбранная карта переживает перерисовку вкладок.
        self._map_sel: str | None = None
        self._ed: dict | None = None
        self.path: str | None = None
        self.dirty = False

        self._build_head()
        self._build_tabs()
        self._build_status()
        self._refresh()

    # ---------- каркас ----------

    def _build_head(self):
        bar = ttk.Frame(self)
        bar.grid(row=0, column=0, sticky="ew", pady=(0, 6))
        ttk.Button(bar, text="Открыть…", command=self.open_file).pack(side="left")
        self.btn_save = ttk.Button(bar, text="Сохранить как…", command=self.save_as,
                                   state="disabled")
        self.btn_save.pack(side="left", padx=(6, 0))
        self.safety = tk.BooleanVar(value=True)
        ttk.Checkbutton(bar, text="Предохранитель (запрет правки непроверенного)",
                        variable=self.safety).pack(side="right")

        self.info = ttk.LabelFrame(self, text="Образ", padding=6)
        self.info.grid(row=1, column=0, sticky="ew", pady=(0, 6))
        self.lbl_info = ttk.Label(self.info, text="файл не открыт", justify="left")
        self.lbl_info.pack(anchor="w")

    def _build_tabs(self):
        self.nb = ttk.Notebook(self)
        self.nb.grid(row=2, column=0, sticky="nsew")
        self.tab_func = ttk.Frame(self.nb, padding=8)
        self.tab_par = ttk.Frame(self.nb, padding=8)
        self.tab_dtc = ttk.Frame(self.nb, padding=8)
        self.tab_raw = ttk.Frame(self.nb, padding=8)
        self.tab_map = ttk.Frame(self.nb, padding=8)
        self.nb.add(self.tab_func, text="Функции")
        self.nb.add(self.tab_par, text="Параметры")
        self.nb.add(self.tab_map, text="Карты")
        self.nb.add(self.tab_dtc, text="Мониторы")
        self.nb.add(self.tab_raw, text="Сырые адреса")

    def _build_status(self):
        self.status = ttk.Label(self, text="", anchor="w")
        self.status.grid(row=3, column=0, sticky="ew", pady=(6, 0))

    def _say(self, text: str):
        self.status.config(text=text)

    # ---------- файл ----------

    def open_file(self):
        p = filedialog.askopenfilename(
            title="Открыть прошивку",
            filetypes=[("Образы прошивок", "*.bin"), ("Все файлы", "*.*")],
        )
        if not p or not self._drop_pending():
            return
        try:
            self.fw = core.Firmware.load(p)
        except Exception as e:
            messagebox.showerror("Не удалось открыть", str(e))
            return
        self.path = p
        self.dirty = False
        self._map_sel = None
        self._refresh()

    def save_as(self):
        if not self.fw:
            return
        base = os.path.splitext(os.path.basename(self.path or "образ"))[0]
        p = filedialog.asksaveasfilename(
            title="Сохранить прошивку",
            defaultextension=".bin",
            initialfile=f"{base}_edit.bin",
            filetypes=[("Образы прошивок", "*.bin")],
        )
        if not p:
            return
        try:
            res = self.fw.save(p)
        except checksum.UnsupportedECU as e:
            messagebox.showerror(
                "Контрольная сумма",
                f"{e}\n\nЗапись отменена: файл с неверной суммой даст P0601.",
            )
            return
        except Exception as e:
            messagebox.showerror("Ошибка записи", str(e))
            return
        self.dirty = False
        messagebox.showinfo(
            "Сохранено",
            f"{p}\n\nКС пересчитана: {res['checksum']}\nsha256: {res['sha256'][:32]}…",
        )
        self._say(f"сохранено: {p}")

    def _touch(self, what: str):
        self.dirty = True
        self._say(what)
        self._refresh_head()

    def _guard(self, level: str) -> bool:
        """True, если правку на этом уровне доверия делать можно."""
        if not trust.needs_confirm(level) or not self.safety.get():
            return True
        messagebox.showwarning(
            "Предохранитель",
            f"{_mark(level)}\n\n{trust.DESCRIPTION.get(level, '')}\n\n"
            "Снимите предохранитель вверху окна, если понимаете, что делаете.",
        )
        return False

    # ---------- перерисовка ----------

    def _refresh(self):
        self._refresh_head()
        self._ed = None
        for tab in (self.tab_func, self.tab_par, self.tab_dtc, self.tab_raw, self.tab_map):
            for w in tab.winfo_children():
                w.destroy()
        if not self.fw:
            ttk.Label(self.tab_func, text="Откройте образ прошивки").pack(anchor="w")
            return
        self._fill_functions()
        self._fill_params()
        self._fill_dtc()
        self._fill_raw()
        self._fill_maps()

    def _refresh_head(self):
        self.btn_save.config(state="normal" if self.fw else "disabled")
        if not self.fw:
            self.lbl_info.config(text="файл не открыт")
            return
        sw = self.fw.sw_id
        entry = markup.get(sw) or {}
        lines = [
            f"{os.path.basename(self.path or '')}   {len(self.fw)} байт"
            + ("   (есть несохранённые правки)" if self.dirty else ""),
        ]
        if sw:
            t = entry.get("trust", {})
            lvl = trust.CHECKED if t.get("checked") else trust.UNVERIFIED
            lines.append(f"ЭБУ: {sw}   тип {entry.get('type') or '?'}   [{_mark(lvl)}]")
            try:
                ok = self.fw.verify_checksum()
                lines.append("КС: " + ("совпадает" if ok else "НЕ СОВПАДАЕТ"))
            except checksum.UnsupportedECU as e:
                lines.append(f"КС: {e}")
        else:
            lines.append("ЭБУ не опознан: разметка недоступна")
        self.lbl_info.config(text="\n".join(lines))

    # ---------- вкладки ----------

    def _fill_functions(self):
        av = self.fw.available()
        if not av:
            ttk.Label(self.tab_func, text="Функций для этого ЭБУ нет").pack(anchor="w")
            return
        for key, f in av.items():
            row = ttk.Frame(self.tab_func)
            row.pack(fill="x", pady=3)
            entry = markup.functions(self.fw.sw_id).get(key, {})
            lvl = entry.get("trust", trust.UNVERIFIED)
            ttk.Label(row, text=f["title"], width=34).pack(side="left")
            ttk.Label(row, text=f"{f['edits']} правок", width=12).pack(side="left")
            tk.Label(row, text=_mark(lvl), fg=TRUST_COLOR.get(lvl, "black")).pack(
                side="left", padx=(0, 8)
            )
            if f.get("error"):
                ttk.Label(row, text=f"разметка повреждена: {f['error']}").pack(side="left")
                continue
            ttk.Button(row, text="Отключить",
                       command=lambda k=key, l=lvl: self._do_disable(k, l)).pack(side="right")

    def _do_disable(self, key: str, level: str):
        if not self._guard(level):
            return
        try:
            edits = self.fw.plan(key)
            bad = self.fw.check(edits)
            if bad:
                messagebox.showerror(
                    "Не применено",
                    f"{len(bad)} расхождений с ожидаемым содержимым.\n\n"
                    + "\n".join(str(m) for m in bad[:6])
                    + "\n\nОбраз не соответствует разметке — возможно, уже правлен.",
                )
                return
            n = self.fw.apply(edits)
        except (KeyError, core.ApplyError) as e:
            messagebox.showerror("Ошибка", str(e))
            return
        self._touch(f"{key}: изменено байт {n}")
        self._refresh()

    def _fill_params(self):
        ps = self.fw.params()
        if not ps:
            ttk.Label(self.tab_par, text="Параметров для этого ЭБУ нет").pack(anchor="w")
            return
        for prm in ps:
            box = ttk.LabelFrame(self.tab_par, text=prm.title, padding=6)
            box.pack(fill="x", pady=4)
            lvl = prm.trust or trust.UNVERIFIED
            tk.Label(box, text=_mark(lvl), fg=TRUST_COLOR.get(lvl, "black")).grid(
                row=0, column=0, columnspan=3, sticky="w"
            )
            lo, hi = prm.safe or prm.limits
            vals = prm.read(bytes(self.fw.data))
            for i, (slot, val) in enumerate(zip(prm.slots, vals), start=1):
                ttk.Label(box, text=slot.label, width=14).grid(row=i, column=0, sticky="w")
                var = tk.IntVar(value=val)
                sc = tk.Scale(box, from_=lo, to=hi, orient="horizontal",
                              variable=var, length=280, resolution=1)
                sc.grid(row=i, column=1, sticky="ew", padx=6)
                ttk.Label(box, text=prm.unit, width=8).grid(row=i, column=2, sticky="w")
                ttk.Button(
                    box, text="Записать",
                    command=lambda p=prm, idx=i - 1, v=var: self._do_param(p, idx, v),
                ).grid(row=i, column=3, padx=(6, 0))
            ttk.Label(box, text=f"рекомендуемый диапазон {lo}..{hi} {prm.unit}").grid(
                row=len(prm.slots) + 1, column=0, columnspan=4, sticky="w", pady=(4, 0)
            )

    def _do_param(self, prm, index: int, var: tk.IntVar):
        lvl = prm.trust or trust.UNVERIFIED
        if not self._guard(lvl):
            return
        values = [None] * len(prm.slots)
        values[index] = var.get()
        warn = prm.outside_safe(values)
        if warn and self.safety.get():
            if not messagebox.askyesno(
                "Вне рекомендуемого диапазона",
                "\n".join(warn) + "\n\nВсё равно записать?",
            ):
                return
        try:
            changes = self.fw.set_param(prm.key, values)
        except ValueError as e:
            messagebox.showerror("Значение", str(e))
            return
        if not changes:
            self._say("значение уже такое")
            return
        self._touch("; ".join(changes))
        self._refresh_head()

    def _fill_dtc(self):
        lay, mons = self.fw.monitors()
        if not lay:
            ttk.Label(self.tab_dtc, text="Раскладка мониторов не найдена").pack(anchor="w")
            return
        head = ttk.Frame(self.tab_dtc)
        head.pack(fill="x")
        tk.Label(head, text=_mark(lay.trust), fg=TRUST_COLOR.get(lay.trust, "black")).pack(
            side="left"
        )
        off = sum(1 for m in mons if not m.enabled)
        ttk.Label(head, text=f"   отключено {off} из {len(mons)}").pack(side="left")

        wrap = ttk.Frame(self.tab_dtc)
        wrap.pack(fill="both", expand=True, pady=(6, 0))
        cols = ("idx", "addr", "state", "codes")
        tree = ttk.Treeview(wrap, columns=cols, show="headings", height=16)
        for c, t, w in (("idx", "idx", 50), ("addr", "адрес", 90),
                        ("state", "состояние", 90), ("codes", "коды", 320)):
            tree.heading(c, text=t)
            tree.column(c, width=w, anchor="w")
        for m in mons:
            tree.insert("", "end", iid=str(m.index), values=(
                m.index, f"0x{m.addr:05X}",
                "включён" if m.enabled else "ОТКЛЮЧЁН",
                ", ".join(m.names),
            ))
        sb = ttk.Scrollbar(wrap, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        bar = ttk.Frame(self.tab_dtc)
        bar.pack(fill="x", pady=(6, 0))
        ttk.Button(bar, text="Отключить выбранный",
                   command=lambda: self._do_monitor(tree, lay, False)).pack(side="left")
        ttk.Button(bar, text="Включить выбранный",
                   command=lambda: self._do_monitor(tree, lay, True)).pack(side="left", padx=6)

    def _do_monitor(self, tree, lay, enable: bool):
        sel = tree.selection()
        if not sel:
            self._say("выберите монитор в списке")
            return
        if not self._guard(lay.trust):
            return
        _, mons = self.fw.monitors()
        target = next((m for m in mons if str(m.index) == sel[0]), None)
        if not target:
            return
        try:
            changed = self.fw.set_monitor(target.names[0], enable)
        except KeyError as e:
            messagebox.showerror("Ошибка", str(e))
            return
        if not changed:
            self._say("состояние уже такое")
            return
        self._touch("; ".join(
            f"{', '.join(m.names)}: {o} -> {n}" for m, o, n in changed
        ))
        self._refresh()

    def _fill_raw(self):
        groups = self.fw.raw_groups()
        if not groups:
            ttk.Label(self.tab_raw, text="Сырых групп для этого ЭБУ нет").pack(anchor="w")
            return
        tk.Label(
            self.tab_raw,
            text=f"{_mark(trust.UNKNOWN)} — {trust.DESCRIPTION[trust.UNKNOWN]}",
            fg=TRUST_COLOR[trust.UNKNOWN],
            justify="left",
        ).pack(anchor="w", pady=(0, 6))

        wrap = ttk.Frame(self.tab_raw)
        wrap.pack(fill="both", expand=True)
        tree = ttk.Treeview(wrap, columns=("group", "addr", "val"),
                            show="headings", height=15)
        for c, t, w in (("group", "группа", 220), ("addr", "адрес", 100),
                        ("val", "значение", 90)):
            tree.heading(c, text=t)
            tree.column(c, width=w, anchor="w")
        for key, g in groups.items():
            for a, v in g["values"]:
                tree.insert("", "end", values=(g["title"], f"0x{a:05X}", f"{v:02X}"))
        sb = ttk.Scrollbar(wrap, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        bar = ttk.Frame(self.tab_raw)
        bar.pack(fill="x", pady=(6, 0))
        ttk.Label(bar, text="новое значение (hex):").pack(side="left")
        val = ttk.Entry(bar, width=6)
        val.pack(side="left", padx=6)
        ttk.Button(bar, text="Записать в выбранный адрес",
                   command=lambda: self._do_poke(tree, val)).pack(side="left")

    def _do_poke(self, tree, entry):
        sel = tree.selection()
        if not sel:
            self._say("выберите адрес в списке")
            return
        if not self._guard(trust.UNKNOWN):
            return
        addr_s = tree.item(sel[0], "values")[1]
        raw = entry.get().strip()
        if not raw:
            self._say("введите значение")
            return
        try:
            addr = int(addr_s, 16)
            value = int(raw, 16)
            old = self.fw.poke(addr, value)
        except (ValueError, core.ApplyError) as e:
            messagebox.showerror("Значение", str(e))
            return
        self._touch(f"0x{addr:05X}: {old:02X} -> {value:02X}")
        self._refresh()

    # ---------- карты ----------

    def _fill_maps(self):
        cat = self.fw.map_catalog()
        if not cat:
            ttk.Label(self.tab_map, text=f"Для {self.fw.sw_id or 'этого образа'} "
                      "каталога карт нет").pack(anchor="w")
            return
        data = bytes(self.fw.data)
        pw = ttk.PanedWindow(self.tab_map, orient="horizontal")
        pw.pack(fill="both", expand=True)
        left = ttk.Frame(pw)
        right = ttk.Frame(pw, padding=(8, 0, 0, 0))
        pw.add(left, weight=0)
        pw.add(right, weight=1)

        flt = tk.StringVar(value="все")
        top = ttk.Frame(left)
        top.pack(fill="x")
        ttk.Label(top, text="показать:").pack(side="left")
        cb = ttk.Combobox(top, textvariable=flt, state="readonly", width=20,
                          values=["все", "2D", "1D", "отличаются от стока"])
        cb.pack(side="left", padx=4)
        ttk.Label(left, text=f"{len(cat.maps)} карт; каталог неполон"
                  if not cat.meta.get("complete", True) else f"{len(cat.maps)} карт"
                  ).pack(anchor="w", pady=(4, 0))

        wrap = ttk.Frame(left)
        wrap.pack(fill="both", expand=True, pady=(4, 0))
        tree = ttk.Treeview(wrap, columns=("id", "shape", "mark", "diff", "name"),
                            show="headings", selectmode="browse")
        for c, t, w in (("id", "адрес", 74), ("shape", "размер", 64), ("mark", "", 26),
                        ("diff", "≠сток", 44), ("name", "назначение", 120)):
            tree.heading(c, text=t)
            tree.column(c, width=w, anchor="w", stretch=(c == "name"))
        tree.tag_configure("closed", foreground=TRUST_COLOR[trust.UNKNOWN])
        tree.tag_configure("changed", foreground=TRUST_COLOR[trust.CHECKED])
        sb = ttk.Scrollbar(wrap, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        def fill():
            tree.delete(*tree.get_children())
            f = flt.get()
            for m in cat.maps:
                diff = m.diff_stock(data)
                if f in ("2D", "1D") and m.kind != f or f.startswith("отлич") and not diff:
                    continue
                tags = ("closed",) if self.fw.map_problems(m) else ("changed",) if diff else ()
                tree.insert("", "end", iid=m.id, tags=tags, values=(
                    m.id, "×".join(map(str, m.shape)) + " " + m.dtype,
                    trust.MARK.get(m.purpose_trust, "?"), diff or "", m.name or ""))
            if self._map_sel and tree.exists(self._map_sel):
                tree.selection_set(self._map_sel)
                tree.see(self._map_sel)

        def pick(_e=None):
            sel = tree.selection()
            if not sel or (self._ed and self._ed["map"].id == sel[0]):
                return
            if not self._drop_pending():
                tree.selection_set(self._ed["map"].id)
                return
            self._map_sel = sel[0]
            self._show_map(cat.find(sel[0]), right)

        cb.bind("<<ComboboxSelected>>", lambda e: fill())
        tree.bind("<<TreeviewSelect>>", pick)
        fill()
        if not self._map_sel:
            ttk.Label(right, text="Выберите карту в списке слева").pack(anchor="w")
        else:
            self._show_map(cat.find(self._map_sel), right)

    def _drop_pending(self) -> bool:
        """True, если неподтверждённых правок карты нет или их можно выбросить."""
        if not self._ed or not any(self._ed["pending"].values()):
            return True
        return messagebox.askyesno(
            "Несохранённые ячейки",
            f"В карте {self._ed['map'].id} есть изменённые, но не записанные в "
            "образ ячейки. Отбросить их?")

    def _show_map(self, m, box):
        for w in box.winfo_children():
            w.destroy()
        data = bytes(self.fw.data)
        bad = self.fw.map_problems(m)
        ed = self._ed = {
            "map": m, "box": box, "closed": bool(bad),
            "pending": {"data": {}, "x": {}, "y": {}},
            "shown": {"data": m.read(data), "x": m.x.read(data),
                      "y": m.y.read(data) if m.y else []},
            "entries": {"data": {}, "x": {}, "y": {}},
        }

        head = ttk.Frame(box)
        head.pack(fill="x")
        ttk.Label(head, text=f"{m.title}", font=("TkDefaultFont", 13, "bold")).pack(anchor="w")
        ttk.Label(head, text=(
            f"{m.kind} {'×'.join(map(str, m.shape))} {m.dtype}"
            f"{f' [{m.unit}]' if m.unit else ''}   данные 0x{m.data:05X}   "
            f"дескриптор 0x{m.desc:05X}   {m.interp}   читается из {', '.join(m.callers)}"
        )).pack(anchor="w")
        tk.Label(head, text=f"структура: {_mark(m.trust)}", fg=TRUST_COLOR.get(m.trust, "black")
                 ).pack(anchor="w")
        tk.Label(head, text=f"назначение: {_mark(m.purpose_trust)} — "
                 f"{trust.DESCRIPTION.get(m.purpose_trust, '')}",
                 fg=TRUST_COLOR.get(m.purpose_trust, "black")).pack(anchor="w")
        for ax in (m.x, m.y):
            if ax and m.shared[ax.name]:
                ttk.Label(head, text=f"ось {ax.name.upper()} общая ещё с "
                          f"{len(m.shared[ax.name])} картами — её правка меняет и их",
                          ).pack(anchor="w")
        for b in bad:
            tk.Label(head, text=f"ПРАВКА ЗАКРЫТА: {b}", fg=TRUST_COLOR[trust.UNKNOWN],
                     wraplength=760, justify="left").pack(anchor="w")
        if m.kind == "2D":
            ttk.Label(head, text=f"строки — ось X 0x{m.x.addr:05X} [{m.x.unit or '?'}], "
                      f"столбцы — ось Y 0x{m.y.addr:05X} [{m.y.unit or '?'}].  "
                      "\nЖирным — отличается от стока, рамкой — ещё не записано.",
                      ).pack(anchor="w", pady=(4, 0))
        else:
            ttk.Label(head, text=f"ось 0x{m.x.addr:05X} [{m.x.unit or '?'}].  "
                      "Жирным — отличается от стока, рамкой — ещё не записано.",
                      ).pack(anchor="w", pady=(4, 0))

        # Сетка в прокручиваемом холсте: 1D бывают по 34 точки, 2D -- 16×16.
        outer = ttk.Frame(box)
        outer.pack(fill="both", expand=True, pady=(6, 0))
        cv = tk.Canvas(outer, highlightthickness=0)
        vs = ttk.Scrollbar(outer, orient="vertical", command=cv.yview)
        hs = ttk.Scrollbar(outer, orient="horizontal", command=cv.xview)
        cv.configure(yscrollcommand=vs.set, xscrollcommand=hs.set)
        hs.pack(side="bottom", fill="x")
        vs.pack(side="right", fill="y")
        cv.pack(side="left", fill="both", expand=True)
        grid = tk.Frame(cv)
        cv.create_window((0, 0), window=grid, anchor="nw")
        grid.bind("<Configure>", lambda e: cv.configure(scrollregion=cv.bbox("all")))

        vals = ed["shown"]["data"]
        lo, hi = (min(vals), max(vals)) if vals else (0, 0)
        if m.kind == "2D":
            tk.Label(grid, text="X \\ Y").grid(row=0, column=0)
            for c in range(m.shape[1]):
                self._cell(grid, "y", c, 0, c + 1, axis=True)
            for r in range(m.shape[0]):
                self._cell(grid, "x", r, r + 1, 0, axis=True)
                for c in range(m.shape[1]):
                    self._cell(grid, "data", r * m.shape[1] + c, r + 1, c + 1, rng=(lo, hi))
        else:
            tk.Label(grid, text="X").grid(row=0, column=0)
            tk.Label(grid, text="значение").grid(row=0, column=1)
            for i in range(m.shape[0]):
                self._cell(grid, "x", i, i + 1, 0, axis=True)
                self._cell(grid, "data", i, i + 1, 1, rng=(lo, hi))

        bar = ttk.Frame(box)
        bar.pack(fill="x", pady=(6, 0))
        st = "disabled" if bad else "normal"
        ttk.Button(bar, text="Записать в образ", state=st,
                   command=self._map_commit).pack(side="left")
        ttk.Button(bar, text="Отменить", command=lambda: self._show_map(m, box)
                   ).pack(side="left", padx=6)
        ttk.Button(bar, text="Вернуть сток", state=st,
                   command=self._map_to_stock).pack(side="left")
        ttk.Label(bar, text="   ко всем ячейкам:").pack(side="left")
        delta = ttk.Entry(bar, width=6)
        delta.insert(0, "+1")
        delta.pack(side="left", padx=4)
        ttk.Button(bar, text="Прибавить", state=st,
                   command=lambda: self._map_shift(delta.get())).pack(side="left")
        self.pending_lbl = ttk.Label(box, text="")
        self.pending_lbl.pack(anchor="w")

    def _cell(self, parent, part, i, row, col, axis=False, rng=(0, 0)):
        ed = self._ed
        m = ed["map"]
        val = ed["shown"][part][i]
        e = tk.Entry(parent, width=5, justify="right", relief="flat",
                     highlightthickness=1, fg="black", disabledforeground="black",
                     readonlybackground=self._heat(val, rng) if not axis else "#e6e6e6")
        e.insert(0, str(val))
        e.grid(row=row, column=col, padx=0, pady=0)
        ed["entries"][part][i] = (e, axis, rng)
        self._style(part, i)
        if ed["closed"]:
            e.config(state="readonly")
            return
        e.bind("<FocusOut>", lambda _e: self._cell_edit(part, i))
        e.bind("<Return>", lambda _e: self._cell_edit(part, i, move=True))

    @staticmethod
    def _heat(v, rng) -> str:
        """Подложка по величине: синее -- меньше, красное -- больше."""
        lo, hi = rng
        t = 0.5 if hi == lo else (v - lo) / (hi - lo)
        cold, warm, mid = (205, 225, 255), (255, 205, 195), (250, 250, 250)
        a, b, k = (cold, mid, t * 2) if t < 0.5 else (mid, warm, (t - 0.5) * 2)
        return "#%02x%02x%02x" % tuple(int(x + (y - x) * k) for x, y in zip(a, b))

    def _stock_of(self, part, i):
        m = self._ed["map"]
        return m.stock[i] if part == "data" else m.axis(part).stock[i]

    def _style(self, part, i, invalid=False):
        ed = self._ed
        e, axis, rng = ed["entries"][part][i]
        pend = ed["pending"][part]
        cur = pend.get(i, ed["shown"][part][i])
        bg = "#ff9a9a" if invalid else "#e6e6e6" if axis else self._heat(cur, rng)
        bold = cur != self._stock_of(part, i)
        e.config(bg=bg, readonlybackground=bg,
                 font=("TkFixedFont", 10, "bold" if bold else "normal"),
                 highlightbackground="#e07000" if i in pend else bg,
                 highlightcolor="#e07000" if i in pend else "#0969da")
        n = sum(len(v) for v in ed["pending"].values())
        if hasattr(self, "pending_lbl"):
            try:
                self.pending_lbl.config(text=f"не записано ячеек: {n}" if n else "")
            except tk.TclError:
                pass

    def _limits(self, part):
        m = self._ed["map"]
        return m.limits if part == "data" else m.axis(part).limits

    def _cell_edit(self, part, i, move=False):
        ed = self._ed
        if not ed or i not in ed["entries"][part]:
            return
        e = ed["entries"][part][i][0]
        text = e.get().strip()
        lo, hi = self._limits(part)
        try:
            v = int(text)
            if not lo <= v <= hi:
                raise ValueError
        except ValueError:
            self._style(part, i, invalid=True)
            self._say(f"{text!r}: нужно целое {lo}..{hi} — значение не принято")
            return
        if v == ed["shown"][part][i]:
            ed["pending"][part].pop(i, None)
        else:
            ed["pending"][part][i] = v
        self._style(part, i)
        if move:
            e.tk_focusNext().focus_set()

    def _set_pending(self, part, i, v):
        ed = self._ed
        e = ed["entries"][part][i][0]
        e.delete(0, "end")
        e.insert(0, str(v))
        if v == ed["shown"][part][i]:
            ed["pending"][part].pop(i, None)
        else:
            ed["pending"][part][i] = v
        self._style(part, i)

    def _map_shift(self, text):
        ed = self._ed
        try:
            d = int(text.strip())
        except ValueError:
            self._say(f"{text!r}: нужно целое со знаком, например +2 или -3")
            return
        lo, hi = self._limits("data")
        new = {i: ed["pending"]["data"].get(i, v) + d for i, v in enumerate(ed["shown"]["data"])}
        out = [i for i, v in new.items() if not lo <= v <= hi]
        if out:
            # Не обрезаем: насыщение в 255 исказило бы форму карты молча.
            messagebox.showerror(
                "Вне разрядности",
                f"{len(out)} ячеек вышли бы за {lo}..{hi}. Ничего не изменено.")
            return
        for i, v in new.items():
            self._set_pending("data", i, v)
        self._say(f"ко всем ячейкам {d:+d} — проверьте и запишите")

    def _map_to_stock(self):
        m = self._ed["map"]
        for part in ("data", "x", "y"):
            for i in self._ed["entries"][part]:
                self._set_pending(part, i, self._stock_of(part, i))
        self._say(f"{m.id}: заводские значения подставлены — проверьте и запишите")

    def _map_commit(self):
        ed = self._ed
        # Фокус может стоять в ячейке, чьё значение ещё не принято.
        self.focus_set()
        self.update()
        m, pend = ed["map"], ed["pending"]
        if not any(pend.values()):
            self._say("изменённых ячеек нет")
            return
        if not self._guard(m.purpose_trust):
            return
        shared = [p for p in ("x", "y") if pend[p] and m.shared[p]]
        if shared and not messagebox.askyesno(
            "Общая ось",
            "\n".join(f"Ось {p.upper()} общая ещё с {len(m.shared[p])} картами: "
                      + ", ".join(o.id for o in m.shared[p][:12])
                      + ("…" if len(m.shared[p]) > 12 else "") for p in shared)
            + "\n\nИх интерполяция тоже сдвинется. Записать?"):
            return
        expect = {p: {i: ed["shown"][p][i] for i in pend[p]} for p in pend}
        try:
            notes = self.fw.set_map(m, pend, expect)
        except (ValueError, core.ApplyError) as e:
            msg = str(e)
            if isinstance(e, core.ApplyError):
                msg += "\n\n" + "\n".join(str(x) for x in e.mismatches[:6])
            messagebox.showerror("Не записано", msg + "\n\nОбраз не изменён.")
            return
        self._ed["pending"] = {"data": {}, "x": {}, "y": {}}
        self._touch(f"{m.id}: изменено значений {len(notes)}")
        self._refresh()


def main() -> int:
    root = tk.Tk()
    try:
        root.call("tk", "scaling", 1.2)
    except tk.TclError:
        pass
    App(root)
    root.geometry("1280x760")
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
